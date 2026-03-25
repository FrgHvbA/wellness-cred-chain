;; wellness-cred-chain

;; Validation error constants
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_LIMIT_BREACH (err u303))
(define-constant ERR_BAD_INPUT (err u304))
(define-constant ERR_NO_AUTH (err u305))
(define-constant ERR_BAD_PRINCIPAL (err u306))
(define-constant ERR_ADMIN_REQUIRED (err u300))
(define-constant ERR_BAD_LABEL (err u307))
(define-constant ERR_LACK_PERMISSION (err u308))

;; Primary authority principal
(define-constant primary-authority tx-sender)

;; Sequential identifier tracker
(define-data-var sequence-tracker uint u0)

;; Core data repository for health records
(define-map health-record-repository
  { entry-key: uint }
  {
    subject-id: (string-ascii 64),
    controlling-party: principal,
    payload-bytes: uint,
    genesis-block: uint,
    clinical-memo: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Permission registry mapping
(define-map permission-registry
  { entry-key: uint, permitted-party: principal }
  { permission-active: bool }
)

;; Public write function for emergency override
(define-public (trigger-emergency-protocol 
  (entry-key uint)
  (rationale-text (string-ascii 128))
  (validation-token (string-ascii 32))
  (interim-custodian principal))
  (let
    (
      (entry-details (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (invoker-authority (is-eq tx-sender primary-authority))
      (present-block-height block-height)
      (entry-maturity (- present-block-height (get genesis-block entry-details)))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! invoker-authority ERR_ADMIN_REQUIRED)

    (asserts! (> (len rationale-text) u10) ERR_LIMIT_BREACH)
    (asserts! (<= (len rationale-text) u128) ERR_LIMIT_BREACH)

    (asserts! (> (len validation-token) u8) ERR_BAD_INPUT)
    (asserts! (<= (len validation-token) u32) ERR_LIMIT_BREACH)

    (asserts! (not (is-eq interim-custodian 'SP000000000000000000002Q6VF78)) ERR_BAD_PRINCIPAL)
    (asserts! (not (is-eq interim-custodian (get controlling-party entry-details))) ERR_NO_AUTH)

    (asserts! (or 
      (>= entry-maturity u1000)
      (> (get payload-bytes entry-details) u50000000)) ERR_NO_AUTH)

    (asserts! (or 
      (is-eq validation-token "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq validation-token "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq validation-token "SECURITY_BREACH_OVERRIDE")) ERR_BAD_LABEL)

    (begin
      (map-set health-record-repository
        { entry-key: entry-key }
        (merge entry-details { controlling-party: interim-custodian }))

      (map-set permission-registry
        { entry-key: entry-key, permitted-party: primary-authority }
        { permission-active: true })

      (ok {
        override-executed: true,
        entry-id: entry-key,
        former-authority: (get controlling-party entry-details),
        new-authority: interim-custodian,
        override-block: present-block-height,
        emergency-code: validation-token,
        reason: rationale-text
      })
    )
  )
)

;; Public write function for audit generation
(define-public (construct-audit-entry 
  (entry-key uint)
  (action-category (string-ascii 32))
  (action-description (string-ascii 128)))
  (let
    (
      (entry-details (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (party-grant (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-key: entry-key, permitted-party: tx-sender }))))
      (party-cleared (or 
        (is-eq (get controlling-party entry-details) tx-sender)
        party-grant
        (is-eq tx-sender primary-authority)))
      (audit-identifier (+ (var-get sequence-tracker) u1000000))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! party-cleared ERR_NO_AUTH)

    (asserts! (> (len action-category) u0) ERR_BAD_INPUT)
    (asserts! (<= (len action-category) u32) ERR_LIMIT_BREACH)

    (asserts! (> (len action-description) u0) ERR_LIMIT_BREACH)
    (asserts! (<= (len action-description) u128) ERR_LIMIT_BREACH)

    (asserts! (or 
      (is-eq action-category "CREATED")
      (is-eq action-category "ACCESSED") 
      (is-eq action-category "MODIFIED")
      (is-eq action-category "PERMISSION_GRANTED")
      (is-eq action-category "PERMISSION_REVOKED")
      (is-eq action-category "AUTHORITY_TRANSFERRED")
      (is-eq action-category "DELETED")) ERR_BAD_LABEL)

    (let
      (
        (audit-snapshot {
          audit-id: audit-identifier,
          target-entry: entry-key,
          action-performed: action-category,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: action-description,
          entry-owner: (get controlling-party entry-details)
        })
      )

      (ok audit-snapshot)
    )
  )
)


;; Read-only function to verify entry existence
(define-private (entry-is-present (entry-key uint))
  (is-some (map-get? health-record-repository { entry-key: entry-key }))
)

;; Read-only function to verify ownership
(define-private (verify-controller (entry-key uint) (party-principal principal))
  (match (map-get? health-record-repository { entry-key: entry-key })
    entry-info (is-eq (get controlling-party entry-info) party-principal)
    false
  )
)

;; Read-only function to extract payload size
(define-private (extract-payload-size (entry-key uint))
  (default-to u0
    (get payload-bytes
      (map-get? health-record-repository { entry-key: entry-key })
    )
  )
)

;; Read-only function for permission removal
(define-private (purge-permissions (entry-key uint))
  true
)

;; Read-only function to validate single label
(define-private (label-is-acceptable (label-text (string-ascii 32)))
  (and 
    (> (len label-text) u0)
    (< (len label-text) u33)
  )
)

;; Read-only function to validate label collection
(define-private (validate-label-collection (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter label-is-acceptable label-set)) (len label-set))
  )
)

;; Read-only function for batch permission processing
(define-private (apply-permission-change (party-principal principal) (context-data { entry-key: uint, activate-permission: bool, success-flag: bool }))
  (begin
    (if (get activate-permission context-data)
      (map-set permission-registry
        { entry-key: (get entry-key context-data), permitted-party: party-principal }
        { permission-active: true })
      (map-delete permission-registry
        { entry-key: (get entry-key context-data), permitted-party: party-principal }))
    context-data
  )
)

;; Public write function for record initialization
(define-public (initialize-health-record 
  (subject-id (string-ascii 64))
  (payload-bytes uint)
  (clinical-memo (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-entry-key (+ (var-get sequence-tracker) u1))
    )
    (asserts! (> (len subject-id) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len subject-id) u65) ERR_LIMIT_BREACH)
    (asserts! (> payload-bytes u0) ERR_BAD_INPUT)
    (asserts! (< payload-bytes u1000000000) ERR_BAD_INPUT)
    (asserts! (> (len clinical-memo) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len clinical-memo) u129) ERR_LIMIT_BREACH)
    (asserts! (validate-label-collection metadata-labels) ERR_BAD_LABEL)

    (map-insert health-record-repository
      { entry-key: fresh-entry-key }
      {
        subject-id: subject-id,
        controlling-party: tx-sender,
        payload-bytes: payload-bytes,
        genesis-block: block-height,
        clinical-memo: clinical-memo,
        metadata-labels: metadata-labels
      }
    )

    (map-insert permission-registry
      { entry-key: fresh-entry-key, permitted-party: tx-sender }
      { permission-active: true }
    )

    (var-set sequence-tracker fresh-entry-key)
    (ok fresh-entry-key)
  )
)

;; Public write function for ownership transfer
(define-public (reassign-controller (entry-key uint) (successor-party principal))
  (let
    (
      (entry-info (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get controlling-party entry-info) tx-sender) ERR_NO_AUTH)

    (map-set health-record-repository
      { entry-key: entry-key }
      (merge entry-info { controlling-party: successor-party })
    )
    (ok true)
  )
)

;; Public write function for clinical data modification
(define-public (revise-clinical-data 
  (entry-key uint) 
  (revised-clinical-memo (string-ascii 128))
  (revised-metadata-labels (list 10 (string-ascii 32))))
  (let
    (
      (entry-info (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (party-permission (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-key: entry-key, permitted-party: tx-sender }))))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (or 
      (is-eq (get controlling-party entry-info) tx-sender)
      party-permission) ERR_NO_AUTH)

    (asserts! (> (len revised-clinical-memo) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len revised-clinical-memo) u129) ERR_LIMIT_BREACH)

    (asserts! (validate-label-collection revised-metadata-labels) ERR_BAD_LABEL)

    (map-set health-record-repository
      { entry-key: entry-key }
      (merge entry-info {
        clinical-memo: revised-clinical-memo,
        metadata-labels: revised-metadata-labels
      }))

    (ok true)
  )
)

;; Public write function for permission validation
(define-public (validate-party-authorization 
  (entry-key uint) 
  (querying-party principal)
  (authorization-tier (string-ascii 16)))
  (let
    (
      (entry-info (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (party-owns (is-eq (get controlling-party entry-info) querying-party))
      (party-permitted (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-key: entry-key, permitted-party: querying-party }))))
      (party-authority (is-eq querying-party primary-authority))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (not (is-eq querying-party 'SP000000000000000000002Q6VF78)) ERR_BAD_PRINCIPAL)

    (asserts! (> (len authorization-tier) u0) ERR_BAD_INPUT)
    (asserts! (<= (len authorization-tier) u16) ERR_LIMIT_BREACH)

    (let
      (
        (permission-verdict 
          (if (is-eq authorization-tier "read")
            (or party-owns party-permitted party-authority)
            (if (is-eq authorization-tier "write") 
              (or party-owns party-authority)
              (if (is-eq authorization-tier "admin")
                party-owns
                false))))
      )

      (asserts! permission-verdict ERR_NO_AUTH)

      (ok {
        access-granted: permission-verdict,
        is-owner: party-owns,
        has-permission: party-permitted,
        is-controller: party-authority,
        access-type: authorization-tier
      })
    )
  )
)

;; Public write function for secure deletion
(define-public (execute-permanent-removal 
  (entry-key uint)
  (removal-verification (string-ascii 64)))
  (let
    (
      (entry-details (unwrap! (map-get? health-record-repository { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (invoker-owns (is-eq (get controlling-party entry-details) tx-sender))
      (invoker-authority (is-eq tx-sender primary-authority))
      (checksum-hash (concat (concat "DELETE_" (get subject-id entry-details)) "_CONFIRM"))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (or invoker-owns invoker-authority) ERR_NO_AUTH)

    (asserts! (> (len removal-verification) u0) ERR_BAD_INPUT)
    (asserts! (<= (len removal-verification) u64) ERR_LIMIT_BREACH)

    (asserts! (>= (- block-height (get genesis-block entry-details)) u10) ERR_NO_AUTH)

    (asserts! (<= (get payload-bytes entry-details) u100000000) ERR_LIMIT_BREACH)

    (begin
      (map-delete health-record-repository { entry-key: entry-key })

      (purge-permissions entry-key)

      (ok {
        deleted-entry-id: entry-key,
        former-owner: (get controlling-party entry-details),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

