;; ColdVault
;; Rates digital-asset custody providers on key-management security,
;; audit frequency, and incident-response posture.
;;
;; Each dimension is scored 1-10.  An aggregate score is derived as a
;; weighted average:
;;   key-mgmt-security  : weight 40
;;   audit-frequency    : weight 30
;;   incident-response  : weight 30
;;
;; Roles
;;   contract-owner  - deploys, can add/remove reviewers and pause the contract
;;   reviewer        - whitelisted principal allowed to submit / update ratings
;;   anyone          - can read provider info and scores

;; ---------------------------------------------------------------------------
;; Constants
;; ---------------------------------------------------------------------------

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-OWNER          (err u100))
(define-constant ERR-NOT-REVIEWER       (err u101))
(define-constant ERR-ALREADY-REVIEWER   (err u102))
(define-constant ERR-NOT-REVIEWER-FOUND (err u103))
(define-constant ERR-PROVIDER-EXISTS    (err u104))
(define-constant ERR-PROVIDER-NOT-FOUND (err u105))
(define-constant ERR-INVALID-SCORE      (err u106))
(define-constant ERR-PAUSED             (err u107))
(define-constant ERR-INVALID-NAME       (err u108))
(define-constant ERR-ALREADY-RATED      (err u110))
(define-constant ERR-RATING-NOT-FOUND   (err u111))
(define-constant ERR-PROVIDER-INACTIVE  (err u112))

;; Score bounds (inclusive)
(define-constant MIN-SCORE u1)
(define-constant MAX-SCORE u10)

;; Aggregate weight denominators
(define-constant WEIGHT-KEY-MGMT u40)
(define-constant WEIGHT-AUDIT    u30)
(define-constant WEIGHT-INCIDENT u30)

;; ---------------------------------------------------------------------------
;; Data vars
;; ---------------------------------------------------------------------------

(define-data-var contract-paused bool false)
(define-data-var provider-nonce  uint u0)   ;; auto-incrementing provider id

;; ---------------------------------------------------------------------------
;; Data maps
;; ---------------------------------------------------------------------------

;; Whitelisted reviewers
(define-map reviewers principal bool)

;; Provider registry keyed by uint id
(define-map providers
  uint
  {
    name:          (string-ascii 64),
    description:   (string-ascii 256),
    registered-by: principal,
    registered-at: uint,        ;; stacks-block-height at registration
    active:        bool
  }
)

;; Lookup: provider name -> id  (ensures unique names)
(define-map provider-name-index (string-ascii 64) uint)

;; Per-reviewer rating for a provider  (provider-id, reviewer) -> scores
(define-map ratings
  { provider-id: uint, reviewer: principal }
  {
    key-mgmt-score:  uint,
    audit-score:     uint,
    incident-score:  uint,
    notes:           (string-ascii 512),
    submitted-at:    uint,
    last-updated-at: uint
  }
)

;; Aggregate tallies per provider - updated incrementally on each rating change
(define-map provider-aggregates
  uint
  {
    rating-count:       uint,
    key-mgmt-sum:       uint,
    audit-sum:          uint,
    incident-sum:       uint,
    weighted-score-sum: uint    ;; sum of per-rating weighted scores (km*40 + af*30 + ir*30)
  }
)

;; ---------------------------------------------------------------------------
;; Private helpers
;; ---------------------------------------------------------------------------

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-reviewer)
  (default-to false (map-get? reviewers tx-sender))
)

(define-private (valid-score (s uint))
  (and (>= s MIN-SCORE) (<= s MAX-SCORE))
)

;; Compute weighted score for one rating submission
(define-private (compute-weighted (km uint) (af uint) (ir uint))
  (+ (* km WEIGHT-KEY-MGMT)
     (* af WEIGHT-AUDIT)
     (* ir WEIGHT-INCIDENT))
)

(define-private (not-paused)
  (not (var-get contract-paused))
)

;; ---------------------------------------------------------------------------
;; Owner administration
;; ---------------------------------------------------------------------------

;; Pause or unpause all state-changing operations
(define-public (set-paused (paused bool))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (var-set contract-paused paused)
    (ok paused)
  )
)

;; Add a reviewer to the whitelist
(define-public (add-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (is-none (map-get? reviewers reviewer)) ERR-ALREADY-REVIEWER)
    (map-set reviewers reviewer true)
    (ok reviewer)
  )
)

;; Remove a reviewer from the whitelist
(define-public (remove-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (is-some (map-get? reviewers reviewer)) ERR-NOT-REVIEWER-FOUND)
    (map-delete reviewers reviewer)
    (ok reviewer)
  )
)

;; ---------------------------------------------------------------------------
;; Provider management
;; ---------------------------------------------------------------------------

;; Register a new custody provider (owner or whitelisted reviewer)
(define-public (register-provider
    (name        (string-ascii 64))
    (description (string-ascii 256)))
  (let
    (
      (caller tx-sender)
      (pid    (+ (var-get provider-nonce) u1))
    )
    (asserts! (not-paused)                                    ERR-PAUSED)
    (asserts! (or (is-owner) (is-reviewer))                   ERR-NOT-REVIEWER)
    (asserts! (> (len name) u0)                               ERR-INVALID-NAME)
    (asserts! (is-none (map-get? provider-name-index name))   ERR-PROVIDER-EXISTS)
    (var-set provider-nonce pid)
    (map-set providers pid
      {
        name:          name,
        description:   description,
        registered-by: caller,
        registered-at: stacks-block-height,
        active:        true
      }
    )
    (map-set provider-name-index name pid)
    (map-set provider-aggregates pid
      {
        rating-count:       u0,
        key-mgmt-sum:       u0,
        audit-sum:          u0,
        incident-sum:       u0,
        weighted-score-sum: u0
      }
    )
    (ok pid)
  )
)

;; Deactivate a provider so new ratings are blocked (owner only)
(define-public (deactivate-provider (provider-id uint))
  (let
    (
      (provider (unwrap! (map-get? providers provider-id) ERR-PROVIDER-NOT-FOUND))
    )
    (asserts! (is-owner) ERR-NOT-OWNER)
    (map-set providers provider-id (merge provider { active: false }))
    (ok provider-id)
  )
)

;; Reactivate a previously deactivated provider (owner only)
(define-public (reactivate-provider (provider-id uint))
  (let
    (
      (provider (unwrap! (map-get? providers provider-id) ERR-PROVIDER-NOT-FOUND))
    )
    (asserts! (is-owner) ERR-NOT-OWNER)
    (map-set providers provider-id (merge provider { active: true }))
    (ok provider-id)
  )
)

;; ---------------------------------------------------------------------------
;; Rating submission and updates
;; ---------------------------------------------------------------------------

;; Submit a new rating for a provider (one per reviewer per provider)
;;
;; Scores are 1-10 on each of the three dimensions:
;;   key-mgmt-score  - quality of key-management practices (HSMs, MPC, cold storage)
;;   audit-score     - frequency and rigour of third-party security audits
;;   incident-score  - maturity of incident-response procedures and track record
(define-public (submit-rating
    (provider-id    uint)
    (key-mgmt-score uint)
    (audit-score    uint)
    (incident-score uint)
    (notes          (string-ascii 512)))
  (let
    (
      (reviewer  tx-sender)
      (provider  (unwrap! (map-get? providers provider-id) ERR-PROVIDER-NOT-FOUND))
      (agg       (unwrap! (map-get? provider-aggregates provider-id) ERR-PROVIDER-NOT-FOUND))
      (rkey      { provider-id: provider-id, reviewer: reviewer })
      (weighted  (compute-weighted key-mgmt-score audit-score incident-score))
    )
    (asserts! (not-paused)                          ERR-PAUSED)
    (asserts! (is-reviewer)                         ERR-NOT-REVIEWER)
    (asserts! (get active provider)                 ERR-PROVIDER-INACTIVE)
    (asserts! (valid-score key-mgmt-score)          ERR-INVALID-SCORE)
    (asserts! (valid-score audit-score)             ERR-INVALID-SCORE)
    (asserts! (valid-score incident-score)          ERR-INVALID-SCORE)
    (asserts! (is-none (map-get? ratings rkey))     ERR-ALREADY-RATED)
    ;; Store individual rating
    (map-set ratings rkey
      {
        key-mgmt-score:  key-mgmt-score,
        audit-score:     audit-score,
        incident-score:  incident-score,
        notes:           notes,
        submitted-at:    stacks-block-height,
        last-updated-at: stacks-block-height
      }
    )
    ;; Update aggregate totals
    (map-set provider-aggregates provider-id
      {
        rating-count:       (+ (get rating-count       agg) u1),
        key-mgmt-sum:       (+ (get key-mgmt-sum       agg) key-mgmt-score),
        audit-sum:          (+ (get audit-sum           agg) audit-score),
        incident-sum:       (+ (get incident-sum        agg) incident-score),
        weighted-score-sum: (+ (get weighted-score-sum  agg) weighted)
      }
    )
    (ok provider-id)
  )
)

;; Update an existing rating (reviewer must have already submitted one)
(define-public (update-rating
    (provider-id    uint)
    (key-mgmt-score uint)
    (audit-score    uint)
    (incident-score uint)
    (notes          (string-ascii 512)))
  (let
    (
      (reviewer     tx-sender)
      (provider     (unwrap! (map-get? providers provider-id) ERR-PROVIDER-NOT-FOUND))
      (rkey         { provider-id: provider-id, reviewer: reviewer })
      (old-rating   (unwrap! (map-get? ratings rkey) ERR-RATING-NOT-FOUND))
      (agg          (unwrap! (map-get? provider-aggregates provider-id) ERR-PROVIDER-NOT-FOUND))
      (old-weighted (compute-weighted
                      (get key-mgmt-score old-rating)
                      (get audit-score    old-rating)
                      (get incident-score old-rating)))
      (new-weighted (compute-weighted key-mgmt-score audit-score incident-score))
    )
    (asserts! (not-paused)                 ERR-PAUSED)
    (asserts! (is-reviewer)                ERR-NOT-REVIEWER)
    (asserts! (get active provider)        ERR-PROVIDER-INACTIVE)
    (asserts! (valid-score key-mgmt-score) ERR-INVALID-SCORE)
    (asserts! (valid-score audit-score)    ERR-INVALID-SCORE)
    (asserts! (valid-score incident-score) ERR-INVALID-SCORE)
    ;; Update individual rating record, preserving the original submission time
    (map-set ratings rkey
      {
        key-mgmt-score:  key-mgmt-score,
        audit-score:     audit-score,
        incident-score:  incident-score,
        notes:           notes,
        submitted-at:    (get submitted-at old-rating),
        last-updated-at: stacks-block-height
      }
    )
    ;; Adjust aggregate: subtract old values, add new values
    (map-set provider-aggregates provider-id
      {
        rating-count:       (get rating-count agg),
        key-mgmt-sum:       (+ (- (get key-mgmt-sum  agg) (get key-mgmt-score old-rating))
                               key-mgmt-score),
        audit-sum:          (+ (- (get audit-sum      agg) (get audit-score    old-rating))
                               audit-score),
        incident-sum:       (+ (- (get incident-sum   agg) (get incident-score old-rating))
                               incident-score),
        weighted-score-sum: (+ (- (get weighted-score-sum agg) old-weighted) new-weighted)
      }
    )
    (ok provider-id)
  )
)

;; ---------------------------------------------------------------------------
;; Read-only queries
;; ---------------------------------------------------------------------------

;; Get full provider record by numeric id
(define-read-only (get-provider (provider-id uint))
  (map-get? providers provider-id)
)

;; Get full provider record by name
(define-read-only (get-provider-by-name (name (string-ascii 64)))
  (match (map-get? provider-name-index name)
    pid  (map-get? providers pid)
    none
  )
)

;; Resolve a provider name to its numeric id
(define-read-only (get-provider-id-by-name (name (string-ascii 64)))
  (map-get? provider-name-index name)
)

;; Get the rating a specific reviewer gave to a specific provider
(define-read-only (get-rating (provider-id uint) (reviewer principal))
  (map-get? ratings { provider-id: provider-id, reviewer: reviewer })
)

;; Get raw aggregate sums and rating count for a provider
(define-read-only (get-provider-aggregates (provider-id uint))
  (map-get? provider-aggregates provider-id)
)

;; Get the average weighted score for a provider.
;;
;; The returned value is the raw weighted average before dividing by WEIGHT-TOTAL (100).
;; Max possible value = 10 * 100 = 1000  (perfect scores on all three dimensions).
;; Returns none if no ratings have been submitted yet.
(define-read-only (get-provider-score (provider-id uint))
  (match (map-get? provider-aggregates provider-id)
    agg
      (let ((cnt (get rating-count agg)))
        (if (is-eq cnt u0)
          none
          (some (/ (get weighted-score-sum agg) cnt))
        )
      )
    none
  )
)

;; Get average scores per dimension (scaled x100 to preserve two decimal places
;; of precision off-chain).  Example: key-mgmt-sum=35, cnt=4 -> 3500/4 = 875 -> 8.75
;; Returns none if no ratings exist.
(define-read-only (get-provider-average-scores (provider-id uint))
  (match (map-get? provider-aggregates provider-id)
    agg
      (let ((cnt (get rating-count agg)))
        (if (is-eq cnt u0)
          none
          (some {
            avg-key-mgmt-x100:  (/ (* (get key-mgmt-sum       agg) u100) cnt),
            avg-audit-x100:     (/ (* (get audit-sum           agg) u100) cnt),
            avg-incident-x100:  (/ (* (get incident-sum        agg) u100) cnt),
            avg-weighted-x100:  (/ (* (get weighted-score-sum  agg) u100) cnt),
            rating-count:       cnt
          })
        )
      )
    none
  )
)

;; Total number of providers ever registered (including inactive)
(define-read-only (get-total-providers)
  (var-get provider-nonce)
)

;; Whether the contract is currently paused
(define-read-only (is-contract-paused)
  (var-get contract-paused)
)

;; Check whether a given principal is a whitelisted reviewer
(define-read-only (is-whitelisted-reviewer (principal-to-check principal))
  (default-to false (map-get? reviewers principal-to-check))
)

;; The deployer / owner of this contract
(define-read-only (get-contract-owner)
  CONTRACT-OWNER
)
