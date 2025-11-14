;; faegis-tracking-infrastructure

;; Transaction result constants
(define-constant ERR_ENTRY_NOT_FOUND (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_BAD_INPUT (err u303))
(define-constant ERR_VALUE_OVERFLOW (err u304))
(define-constant ERR_NOT_AUTHORIZED (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_NO_PERMISSION (err u308))
(define-constant ERR_VERIFICATION_FAILED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_FLAG_EXISTS (err u311))
(define-constant ERR_FLAG_MISSING (err u312))

;; Contract deployer address serves as root administrator
(define-constant ROOT_ADMIN tx-sender)

;; Tracks total number of registered entries
(define-data-var entry-counter uint u0)

;; Primary storage for asset entry records
(define-map asset-registry
  { entry-id: uint }
  {
    name-field: (string-ascii 64),
    owner-address: principal,
    value-amount: uint,
    created-height: uint,
    location-data: (string-ascii 32),
    extra-info: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Tracks which principals are monitoring which entries
(define-map tracking-ledger
  { watcher-address: principal, entry-id: uint }
  {
    tracking-start-height: uint,
    tracking-update-height: uint
  }
)

;; Permission grants for read access to entries
(define-map permission-grants
  { entry-id: uint, viewer-address: principal }
  { 
    has-permission: bool,
    granted-by: principal,
    granted-at-height: uint
  }
)

;; Validates that category tags meet format requirements
(define-private (validate-category-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Creates a new asset entry with full metadata
(define-public (create-asset-entry (name (string-ascii 64)) (value uint) (location (string-ascii 32)) 
                                    (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_BAD_INPUT)
    (asserts! (< (len name) u65) ERR_BAD_INPUT)
    (asserts! (is-value-valid value) ERR_VALUE_OVERFLOW)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len info) u0) ERR_BAD_INPUT)
    (asserts! (< (len info) u129) ERR_BAD_INPUT)
    (asserts! (validate-category-list tags) ERR_BAD_INPUT)

    (map-insert asset-registry
      { entry-id: next-id }
      {
        name-field: name,
        owner-address: tx-sender,
        value-amount: value,
        created-height: block-height,
        location-data: location,
        extra-info: info,
        category-tags: tags
      }
    )

    (map-insert permission-grants
      { entry-id: next-id, viewer-address: tx-sender }
      { 
        has-permission: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (var-set entry-counter next-id)
    (ok next-id)
  )
)

;; Updates all mutable fields of an existing entry
(define-public (update-asset-entry (entry-id uint) (new-name (string-ascii 64)) (new-value uint) 
                                    (new-location (string-ascii 32)) (new-info (string-ascii 128)) 
                                    (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-address existing-entry) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_BAD_INPUT)
    (asserts! (< (len new-name) u65) ERR_BAD_INPUT)
    (asserts! (is-value-valid new-value) ERR_VALUE_OVERFLOW)
    (asserts! (> (len new-location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-info) u0) ERR_BAD_INPUT)
    (asserts! (< (len new-info) u129) ERR_BAD_INPUT)
    (asserts! (validate-category-list new-tags) ERR_BAD_INPUT)

    (map-set asset-registry
      { entry-id: entry-id }
      (merge existing-entry { 
        name-field: new-name, 
        value-amount: new-value, 
        location-data: new-location, 
        extra-info: new-info, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Transfers ownership of an entry to a new principal
(define-public (transfer-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (is-principal-valid new-owner) ERR_PRINCIPAL_INVALID)

    (map-set asset-registry
      { entry-id: entry-id }
      (merge existing-entry { owner-address: new-owner })
    )

    (map-set permission-grants
      { entry-id: entry-id, viewer-address: new-owner }
      {
        has-permission: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants read permission to another principal for an entry
(define-public (grant-read-access (entry-id uint) (recipient principal))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { entry-id: entry-id, viewer-address: recipient }
      { 
        has-permission: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Removes read permission from a principal for an entry
(define-public (revoke-read-access (entry-id uint) (target principal))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (existing-permission (unwrap! (map-get? permission-grants { entry-id: entry-id, viewer-address: target }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq target tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-grants { entry-id: entry-id, viewer-address: target })

    (if (has-tracking-flag entry-id target)
      (map-delete tracking-ledger { watcher-address: target, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Allows a viewer to mark an entry as being tracked
(define-public (mark-as-tracked (entry-id uint))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (can-view entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (has-tracking-flag entry-id tx-sender)) ERR_FLAG_EXISTS)

    (map-insert tracking-ledger
      { watcher-address: tx-sender, entry-id: entry-id }
      {
        tracking-start-height: block-height,
        tracking-update-height: block-height
      }
    )
    (ok true)
  )
)

;; Performs verification using a challenge-response mechanism
(define-public (perform-challenge-verification (entry-id uint) (challenge-value uint) (operation-type (string-ascii 32)))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (existing-permission (unwrap! (map-get? permission-grants { entry-id: entry-id, viewer-address: tx-sender }) ERR_NO_PERMISSION))
      (calculated-response (+ entry-id block-height (get value-amount existing-entry)))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (can-view entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len operation-type) u0) ERR_BAD_INPUT)
    (asserts! (< (len operation-type) u33) ERR_BAD_INPUT)
    (asserts! (> challenge-value u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod calculated-response u1000) (mod challenge-value u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { entry-id: entry-id, viewer-address: tx-sender }
      (merge existing-permission { granted-at-height: block-height })
    )

    (ok calculated-response)
  )
)

;; Records an audit log entry for compliance purposes
(define-public (record-audit-log (entry-id uint) (action-type (string-ascii 32)) (log-details (string-ascii 96)))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (can-view entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len action-type) u0) ERR_BAD_INPUT)
    (asserts! (< (len action-type) u33) ERR_BAD_INPUT)
    (asserts! (> (len log-details) u0) ERR_BAD_INPUT)
    (asserts! (< (len log-details) u97) ERR_BAD_INPUT)

    (map-set permission-grants
      { entry-id: entry-id, viewer-address: tx-sender }
      { 
        has-permission: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Checks if a value is within acceptable range
(define-private (is-value-valid (value uint))
  (and (> value u0) (< value u1000000000))
)

;; Checks if an entry exists in the registry
(define-private (entry-exists (entry-id uint))
  (is-some (map-get? asset-registry { entry-id: entry-id }))
)

;; Verifies if a principal is the owner of an entry
(define-private (is-owner (entry-id uint) (principal-check principal))
  (match (map-get? asset-registry { entry-id: entry-id })
    entry-data (is-eq (get owner-address entry-data) principal-check)
    false
  )
)

;; Validates that a principal address is not the burn address
(define-private (is-principal-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Checks if a principal has permission to view an entry
(define-private (can-view (entry-id uint) (viewer principal))
  (match (map-get? permission-grants { entry-id: entry-id, viewer-address: viewer })
    permission-data (get has-permission permission-data)
    false
  )
)

;; Checks if a principal has a tracking flag set for an entry
(define-private (has-tracking-flag (entry-id uint) (watcher principal))
  (is-some (map-get? tracking-ledger { watcher-address: watcher, entry-id: entry-id }))
)

;; Retrieves the value amount for a given entry
(define-private (get-entry-value (entry-id uint))
  (default-to u0 
    (get value-amount 
      (map-get? asset-registry { entry-id: entry-id })
    )
  )
)

;; Validates a single category tag format
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Runs comprehensive validation checks on an entry
(define-public (run-integrity-check (entry-id uint))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (owner-permission (map-get? permission-grants { entry-id: entry-id, viewer-address: (get owner-address existing-entry) }))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-permission) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get name-field existing-entry)) u0) (< (len (get name-field existing-entry)) u65)) ERR_BAD_INPUT)
    (asserts! (is-value-valid (get value-amount existing-entry)) ERR_VALUE_OVERFLOW)
    (asserts! (and (> (len (get location-data existing-entry)) u0) (< (len (get location-data existing-entry)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get extra-info existing-entry)) u0) (< (len (get extra-info existing-entry)) u129)) ERR_BAD_INPUT)
    (asserts! (validate-category-list (get category-tags existing-entry)) ERR_BAD_INPUT)

    (ok true)
  )
)

;; Administrative function to forcibly reassign ownership with justification
(define-public (admin-force-transfer (entry-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (existing-entry (unwrap! (map-get? asset-registry { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender ROOT_ADMIN) ERR_NOT_AUTHORIZED)
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-principal-valid new-owner) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_BAD_INPUT)
    (asserts! (< (len justification) u65) ERR_BAD_INPUT)
    (asserts! (not (is-eq new-owner (get owner-address existing-entry))) ERR_VERIFICATION_FAILED)

    (map-set asset-registry
      { entry-id: entry-id }
      (merge existing-entry { owner-address: new-owner })
    )

    (map-set permission-grants
      { entry-id: entry-id, viewer-address: new-owner }
      {
        has-permission: true,
        granted-by: ROOT_ADMIN,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

