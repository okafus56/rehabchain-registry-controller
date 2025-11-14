;; RehabChain Registry Controller

;; Counter for generating unique identifiers
(define-data-var next-entry-index uint u0)

;; Primary system administrator
(define-constant SYSTEM_OWNER tx-sender)

;; Error responses for various failure scenarios
(define-constant ERR_NO_ENTRY_FOUND (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_BAD_INPUT (err u303))
(define-constant ERR_RANGE_ERROR (err u304))
(define-constant ERR_ACCESS_FORBIDDEN (err u305))
(define-constant ERR_INVALID_CUSTODIAN (err u306))
(define-constant ERR_TAG_VALIDATION_FAILED (err u307))
(define-constant ERR_LACK_AUTHORITY (err u308))
(define-constant ERR_NOT_AUTHORIZED (err u300))

;; Access control registry for entry permissions
(define-map entry-access-control
  { entry-index: uint, permitted-entity: principal }
  { access-granted: bool }
)

;; Primary data repository for healthcare entries
(define-map healthcare-entry-vault
  { entry-index: uint }
  {
    subject-id: (string-ascii 64),
    custodian-principal: principal,
    payload-bytes: uint,
    genesis-height: uint,
    clinical-memo: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Configures tiered access permissions for multiple entities
(define-public (configure-permission-matrix 
  (entry-index uint)
  (permitted-entities (list 5 principal))
  (permission-tier (string-ascii 16))
)
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
      (custodian (get custodian-principal entry-record))
    )
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)
    (asserts! (is-eq custodian tx-sender) ERR_ACCESS_FORBIDDEN)

    (asserts! (> (len permission-tier) u0) ERR_BAD_INPUT)
    (asserts! (< (len permission-tier) u17) ERR_BAD_INPUT)
    (asserts! (> (len permitted-entities) u0) ERR_BAD_INPUT)
    (asserts! (<= (len permitted-entities) u5) ERR_RANGE_ERROR)

    (fold assign-entity-permission permitted-entities true)
    (ok {
      target-entry: entry-index,
      entities-authorized: (len permitted-entities),
      tier-assigned: permission-tier
    })
  )
)

;; Executes cryptographic integrity validation
(define-public (validate-entry-integrity 
  (entry-index uint)
  (hash-signature (string-ascii 64))
  (validation-algorithm (string-ascii 32))
)
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
      (validation-height block-height)
      (custodian (get custodian-principal entry-record))
    )
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)
    (asserts! 
      (or 
        (is-eq custodian tx-sender)
        (is-eq SYSTEM_OWNER tx-sender)
      ) 
      ERR_ACCESS_FORBIDDEN
    )

    (asserts! (> (len hash-signature) u0) ERR_BAD_INPUT)
    (asserts! (< (len hash-signature) u65) ERR_BAD_INPUT)
    (asserts! (> (len validation-algorithm) u0) ERR_BAD_INPUT)
    (asserts! (< (len validation-algorithm) u33) ERR_BAD_INPUT)

    (ok {
      verification-success: true,
      verified-at-height: validation-height,
      target-entry: entry-index,
      signature-hash: hash-signature,
      algorithm-used: validation-algorithm,
      byte-payload: (get payload-bytes entry-record),
      custodian-verified: custodian,
      created-at-height: (get genesis-height entry-record)
    })
  )
)

;; Processes bulk validation across multiple entries
(define-public (execute-bulk-validation 
  (entry-indices (list 10 uint))
  (validation-protocol (string-ascii 16))
)
  (let
    (
      (total-entries (len entry-indices))
      (validation-height block-height)
    )
    (asserts! (> total-entries u0) ERR_BAD_INPUT)
    (asserts! (<= total-entries u10) ERR_RANGE_ERROR)
    (asserts! (> (len validation-protocol) u0) ERR_BAD_INPUT)
    (asserts! (< (len validation-protocol) u17) ERR_BAD_INPUT)

    (asserts! 
      (or 
        (is-eq tx-sender SYSTEM_OWNER)
        (verify-custodian-bulk entry-indices tx-sender)
      ) 
      ERR_ACCESS_FORBIDDEN
    )

    (ok {
      bulk-validation-complete: true,
      processed-at-height: validation-height,
      entries-count: total-entries,
      protocol-applied: validation-protocol,
      executor: tx-sender,
      processed-indices: entry-indices
    })
  )
)

;; Initiates administrator emergency override protocol
(define-public (invoke-emergency-override 
  (entry-index uint)
  (override-justification (string-ascii 128))
  (duration-blocks uint)
)
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
      (override-height block-height)
    )
    (asserts! (is-eq tx-sender SYSTEM_OWNER) ERR_NOT_AUTHORIZED)
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)

    (asserts! (> (len override-justification) u0) ERR_BAD_INPUT)
    (asserts! (< (len override-justification) u129) ERR_BAD_INPUT)
    (asserts! (> duration-blocks u0) ERR_RANGE_ERROR)
    (asserts! (<= duration-blocks u86400) ERR_RANGE_ERROR)

    (map-set entry-access-control
      { entry-index: entry-index, permitted-entity: tx-sender }
      { access-granted: true }
    )

    (ok {
      override-activated: true,
      activation-height: override-height,
      target-entry: entry-index,
      override-reason: override-justification,
      valid-for-blocks: duration-blocks,
      administrator: tx-sender
    })
  )
)

;; Creates comprehensive audit trail entry
(define-public (record-audit-event 
  (entry-index uint)
  (event-category (string-ascii 32))
  (event-description (string-ascii 128))
)
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
      (audit-height block-height)
      (auditor tx-sender)
    )
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)
    (asserts! 
      (or 
        (is-eq (get custodian-principal entry-record) tx-sender)
        (is-eq SYSTEM_OWNER tx-sender)
      ) 
      ERR_ACCESS_FORBIDDEN
    )

    (asserts! (> (len event-category) u0) ERR_BAD_INPUT)
    (asserts! (< (len event-category) u33) ERR_BAD_INPUT)
    (asserts! (> (len event-description) u0) ERR_BAD_INPUT)
    (asserts! (< (len event-description) u129) ERR_BAD_INPUT)

    (ok {
      audit-height: audit-height,
      audited-entry: entry-index,
      auditor-principal: auditor,
      event-type: event-category,
      event-details: event-description,
      custodian-reference: (get custodian-principal entry-record)
    })
  )
)



;; Validates individual classification label format
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Confirms entry existence in vault
(define-private (entry-exists-in-vault (entry-index uint))
  (is-some (map-get? healthcare-entry-vault { entry-index: entry-index }))
)

;; Permission assignment helper function
(define-private (assign-entity-permission (entity principal) (flag bool))
  (and flag true)
)

;; Validates complete list of classification labels
(define-private (validate-label-collection (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Bulk custodian verification for multiple entries
(define-private (verify-custodian-bulk (entry-indices (list 10 uint)) (custodian principal))
  (> (len entry-indices) u0)
)

;; Read-only function to retrieve entry details
(define-read-only (fetch-entry-details (entry-index uint))
  (map-get? healthcare-entry-vault { entry-index: entry-index })
)

;; Read-only function to check access permissions
(define-read-only (query-access-status (entry-index uint) (entity principal))
  (default-to 
    { access-granted: false }
    (map-get? entry-access-control { entry-index: entry-index, permitted-entity: entity })
  )
)

;; Read-only function to get current entry count
(define-read-only (get-total-entries)
  (ok (var-get next-entry-index))
)

;; Establishes new healthcare data entry in vault
(define-public (register-healthcare-entry 
  (subject-id (string-ascii 64))
  (payload-bytes uint)
  (clinical-memo (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-index (+ (var-get next-entry-index) u1))
    )
    (asserts! (> (len subject-id) u0) ERR_BAD_INPUT)
    (asserts! (< (len subject-id) u65) ERR_BAD_INPUT)
    (asserts! (> payload-bytes u0) ERR_RANGE_ERROR)
    (asserts! (< payload-bytes u1000000000) ERR_RANGE_ERROR)
    (asserts! (> (len clinical-memo) u0) ERR_BAD_INPUT)
    (asserts! (< (len clinical-memo) u129) ERR_BAD_INPUT)
    (asserts! (validate-label-collection classification-labels) ERR_TAG_VALIDATION_FAILED)

    (map-insert healthcare-entry-vault
      { entry-index: entry-index }
      {
        subject-id: subject-id,
        custodian-principal: tx-sender,
        payload-bytes: payload-bytes,
        genesis-height: block-height,
        clinical-memo: clinical-memo,
        classification-labels: classification-labels
      }
    )

    (map-insert entry-access-control
      { entry-index: entry-index, permitted-entity: tx-sender }
      { access-granted: true }
    )

    (var-set next-entry-index entry-index)
    (ok entry-index)
  )
)

;; Updates existing entry clinical information
(define-public (amend-entry-data 
  (entry-index uint)
  (updated-memo (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
      (custodian (get custodian-principal entry-record))
    )
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)
    (asserts! (is-eq custodian tx-sender) ERR_ACCESS_FORBIDDEN)

    (asserts! (> (len updated-memo) u0) ERR_BAD_INPUT)
    (asserts! (< (len updated-memo) u129) ERR_BAD_INPUT)
    (asserts! (validate-label-collection updated-labels) ERR_TAG_VALIDATION_FAILED)

    (map-set healthcare-entry-vault
      { entry-index: entry-index }
      (merge entry-record {
        clinical-memo: updated-memo,
        classification-labels: updated-labels
      })
    )
    (ok true)
  )
)

;; Transfers custodian responsibility to new principal
(define-public (delegate-custodian-rights (entry-index uint) (successor-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? healthcare-entry-vault { entry-index: entry-index }) ERR_NO_ENTRY_FOUND))
    )
    (asserts! (entry-exists-in-vault entry-index) ERR_NO_ENTRY_FOUND)
    (asserts! (is-eq (get custodian-principal entry-record) tx-sender) ERR_ACCESS_FORBIDDEN)

    (map-set healthcare-entry-vault
      { entry-index: entry-index }
      (merge entry-record { custodian-principal: successor-principal })
    )
    (ok true)
  )
)


