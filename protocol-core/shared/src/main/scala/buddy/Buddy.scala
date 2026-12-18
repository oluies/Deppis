package buddy

/** Buddy relationships and the buddy book (T024; FR-002, FR-015, FR-018).
  *
  *   - A pair has exactly one relationship; re-adding an active pair is rejected (no dup, FR-002).
  *   - States: Pending -> Confirmed (safety number matched) or -> Removed (mismatch / removal).
  *   - The book holds PAIRS, one per peer device. It is capped at `MaxPairs`; the next add is
  *     rejected predictably. FR-015's 512 is a limit on CONTACTS (people), enforced by the engine's
  *     contact layer: at most `MaxBuddies` contacts of up to `MaxDevices` devices each, plus the
  *     user's own other devices (design/multi-device.md §4.2).
  *   - Removal stops future delivery (FR-018) without deleting history that would be needed to
  *     avoid re-creating a duplicate.
  *
  * Immutable: every mutator returns a new `BuddyBook`. */
object Buddy:
  /** Contacts (people) per user: FR-015's target. */
  val MaxBuddies: Int = 512

  /** Devices per user, own and each contact's (design/multi-device.md §4.2, proposed). */
  val MaxDevices: Int = 4

  /** Pairs a device can hold: every device of every contact plus the user's other devices,
    * 512 × 4 + 3 = 2,051. The notify digest (`notify.Notification.MaxBits`) is sized above this. */
  val MaxPairs: Int = MaxBuddies * MaxDevices + (MaxDevices - 1)

  enum BuddyState:
    case Pending, Confirmed, Removed

  final case class BuddyRelationship(
      pairId: String,
      safetyNumber: String,
      state: BuddyState,
      // The retained ADDRESSING root (`KeySchedule.addrKey`) — retrieval tokens + notify bit derive
      // from this, NOT the raw pair key (which is wiped after the forward-secrecy root split). Never
      // crosses the engine boundary.
      addrKey: Array[Byte],
      // The PEER's notify aggregation label (the label THEY fetch their digest under), learned at
      // pairing. The engine signals this when it sends this buddy a real frame so the peer's "mail
      // waiting" fires. Empty ⇒ local-only (no notify delivery for this buddy). Not secret — the
      // store/notify host sees it anyway when the peer fetches — but it never crosses the API boundary.
      peerNotifyLabel: Array[Byte] = Array.emptyByteArray
  )

  final class BuddyBook private (private val rels: Map[String, BuddyRelationship]):
    /** Active (non-removed) pairs — the quantity `MaxPairs` applies to. */
    def size: Int = rels.valuesIterator.count(_.state != BuddyState.Removed)
    def confirmedCount: Int = rels.valuesIterator.count(_.state == BuddyState.Confirmed)
    def get(pairId: String): Option[BuddyRelationship] = rels.get(pairId)

    /** Every relationship in ANY state (Pending/Confirmed/Removed). The engine uses these — FILTERED to
      * the ACTIVE set (non-Removed) — to compute notify-bit ambiguity (T041c): a confirmed buddy's set
      * bit is a guaranteed hit only if no other ACTIVE relationship (Pending included, for the confirm
      * window) shares its rotated bit that round. Removed entries are kept here only for duplicate-add
      * detection and are excluded from that count, so the ambiguity set stays bounded by `MaxPairs`. */
    def relationships: Iterable[BuddyRelationship] = rels.values

    def add(rel: BuddyRelationship): Either[String, BuddyBook] =
      if rels.get(rel.pairId).exists(_.state != BuddyState.Removed) then Left("duplicate buddy")
      else if size >= MaxPairs then Left(s"pair cap $MaxPairs reached")
      else Right(BuddyBook(rels.updated(rel.pairId, rel)))

    def confirm(pairId: String, matched: Boolean): Either[String, BuddyBook] =
      rels.get(pairId) match
        case Some(r) if r.state == BuddyState.Pending =>
          val next = if matched then BuddyState.Confirmed else BuddyState.Removed
          Right(BuddyBook(rels.updated(pairId, r.copy(state = next))))
        case Some(_) => Left("relationship is not pending")
        case None => Left("unknown pair")

    def remove(pairId: String): Either[String, BuddyBook] =
      rels.get(pairId) match
        case Some(r) => Right(BuddyBook(rels.updated(pairId, r.copy(state = BuddyState.Removed))))
        case None => Left("unknown pair")

  object BuddyBook:
    def empty: BuddyBook = BuddyBook(Map.empty)
    private def apply(m: Map[String, BuddyRelationship]): BuddyBook = new BuddyBook(m)
