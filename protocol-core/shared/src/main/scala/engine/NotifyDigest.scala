package engine

import token.RetrievalToken

/** The PING notify digest layout (T041b): one-hot bits, one per pair (`notify.Notification.MaxBits`,
  * 4,096 since design/multi-device.md §4.2). The
  * single source of truth for the per-buddy bit derivation — the engine and every test/e2e must use
  * this, so a change can't silently leave a test mirroring stale logic. */
object NotifyDigest:
  /** Digest size in bits (= `notify.Notification.MaxBits` = obsd `MAX_BIT`). */
  val Bits: Int = _root_.notify.Notification.MaxBits

  /** Digest size in bytes. */
  val Bytes: Int = _root_.notify.Notification.DigestBytes

  /** The bit a pair signals/checks IN A GIVEN ROUND, derived from the shared pair key AND the public
    * round id (so both sides agree without any extra channel).
    *
    * T041c (collision-free notify): rotating the bit per round makes any collision between two of a
    * receiver's buddies TRANSIENT rather than permanent. The receiver therefore serves a buddy only
    * when its set bit is UNAMBIGUOUS that round (no sibling shares it) — a guaranteed hit, so the
    * read-token stream is non-recurrent (FR-014) unconditionally; an ambiguous round defers to a
    * cover read and the buddies re-signal next round, where rotation almost surely separates them.
    * See `Engine.tick`. (This realizes T041c's GOAL via per-round rotation rather than a static
    * pairing-time lease, which the lease-less, derive-from-shared-secret architecture cannot carry;
    * design: specs/.../design/notify-bit-lease.md.) */
  def bit(pairKey: Array[Byte], roundId: Long): Int =
    val b = RetrievalToken.derive(pairKey, "notify-bit", "", roundId)
    (((b(0) & 0xff) << 8) | (b(1) & 0xff)) % Bits

  /** A FIXED-WIDTH (32-byte) tag for an aggregation label, used on the wire for BOTH signaling and
    * fetching. The sealed signal token is `[round(8)][bit(2)][label]` (+ fixed AEAD overhead), so its
    * length grows with the label; if a real signal used the peer's arbitrary-length `clientLabel` and a
    * decoy used a 32-byte void label, the untrusted host could tell active from idle (and which buddy,
    * across differing label lengths) by RPC size. Tagging every label to a constant width makes every
    * signal/fetch the same length. It is deterministic, so a sender's `labelTag(peerLabel)` matches the
    * receiver's `labelTag(clientLabel)` for the same raw label (the front aggregates by the tag). */
  def labelTag(rawLabel: Array[Byte]): Array[Byte] =
    RetrievalToken.derive(rawLabel, "notify-label", "", 0L)

  /** Is `bit` set in `digest`? */
  def isSet(digest: Array[Byte], bit: Int): Boolean =
    val idx = bit >> 3
    idx < digest.length && (digest(idx) & (1 << (bit & 7))) != 0
