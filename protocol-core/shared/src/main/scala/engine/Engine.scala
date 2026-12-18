package engine

import buddy.Buddy
import buddy.Buddy.{BuddyBook, BuddyRelationship, BuddyState}
import frame.Frame
import handshake.Handshake
import kem.HybridKem
import privacy.Privacy
import schedule.Schedule
import token.RetrievalToken

import java.nio.charset.StandardCharsets.UTF_8
import scala.collection.mutable

/** The protocol engine (T019) — the single source of truth (Constitution VII) behind the narrow,
  * versioned API in `contracts/engine-api.md`. The Flutter UI holds presentation state only; ALL
  * protocol/crypto state lives here.
  *
  * This is pure cross-platform Scala: it compiles unchanged to the JVM (tested here with the real
  * JCA `Kdf`) and to Scala.js (where `Kdf` is provided per-platform). The JSON boundary
  * ([[Engine.handle]]) and the `@JSExportTopLevel` facade are what Dart talks to.
  *
  * Hard rules enforced (engine-api.md):
  *   - The engine NEVER returns key material or raw tokens to the caller (only `pairId` /
  *     `safetyNumber` leave the boundary; `pairKey` never does).
  *   - Every call carries `apiVersion`; a mismatch is refused (forward/backward-compat safety).
  *   - Errors carry a fixed `code` + a non-secret-dependent `message` (Constitution II).
  *
  * Real metadata privacy needs an attested backend; with no backend wired the engine reports the
  * dev privacy status, so the UI shows `DEV, NO METADATA PRIVACY` (FR-016, Constitution IV). */
object EngineApi:
  /** API version the engine speaks. The Dart bridge sends this on every call. */
  val Version: String = "1"

/** Add-friend role. The handshake is symmetric (both sides derive the same values from the shared
  * secret), so the role does not change the derivation; it is validated and recorded for clarity. */
enum BuddyRole:
  case Initiator, Responder

object BuddyRole:
  def parse(s: String): Either[EngineError, BuddyRole] = s match
    case "initiator" => Right(Initiator)
    case "responder" => Right(Responder)
    case _ => Left(EngineError("invalid_arg", "role must be initiator or responder"))

/** Fixed, non-secret-dependent error (Constitution II). */
final case class EngineError(code: String, message: String)

/** Cadence + bounds for the CONTINUOUS post-quantum rekey (design/continuous-pq-ratchet.md §3.3
  * option (c), §7 Phase 3, §9 open questions 1–2). These are the deliberate threat-model decisions
  * the design doc refuses to default silently — named here, with their rationale, so the Phase 5
  * security reviewer can argue with the numbers rather than reverse-engineer them.
  *
  * HONEST SCOPE (Constitution IV): none of this changes a privacy or PQ LABEL. The labeling gate is
  * Phase 5 (the `pq_post_compromise_security` model + human review); `DEV, NO METADATA PRIVACY`
  * stands regardless of how many epochs fold. */
object PqRekey:
  /** The HARD ceiling: at most this many content messages (sent + received on a pair) pass before a
    * rekey is started. This IS the PQ post-compromise window of design §1.3 G3 — after a classical
    * state compromise, a CRQC adversary reads at most this many further messages before the next
    * ML-KEM secret it cannot compute re-hardens the root. 100 is chosen as the doc's own worked
    * example (§3.1: "amortized over a cadence of, say, N = 100 message steps … ~19 % frame overhead"
    * worst case) and sits in the same order as iMessage PQ3's ~50-message/periodic rekey (§9 Q1).
    * Lower ⇒ a tighter window, more bandwidth; the knob is here precisely so that trade is explicit. */
  val StepCeiling: Int = 100

  /** The OPPORTUNISTIC floor (doc option (c) / (a-i)): on a round where the pair has nothing to
    * send, a rekey costs ZERO marginal frames — its chunk frame simply replaces the cover write the
    * round would have emitted anyway, and the store sees the same one uniform 256-byte write either
    * way. So rekey early when it is free, but not so eagerly that a one-message-then-idle pair burns
    * ~19 frames and an ML-KEM keygen per message: 8 amortizes a full rekey over ≥ 8 messages while
    * still hardening a pair (especially a CLASSICAL pairing — doc §1.2) long before the ceiling. */
  val IdleMinSteps: Int = 8

  /** Bounded rekey lifetime in rounds (Constitution II / doc §4.4: "a bounded rekey timeout (and
    * wipe) is required so a stalled rekey does not leave 2.4 KB of KEM secret resident
    * indefinitely"). Generous by ~25×: a ~19-frame transfer needs ≤ ~76 rounds even when the
    * scheduler cedes only 1 busy round in `ChunkScheduler.Policy.Default.busyStride` = 4 to chunks,
    * so this only fires on a genuinely stalled/stranded transfer, never on a slow one.
    *
    * The timeout is NOT applied past an attempt's point of no return (`Engine.safeToAbort`: the
    * confirm exchange, from which the peer is committed to folding). Tearing down there would either
    * diverge the chains or strand the peer, both strictly worse than holding 32 bytes of `ss`. This
    * costs the doc's requirement nothing: the 2464-byte keypair secret this bound exists for is
    * wiped the instant `decaps` returns — strictly BEFORE the initiator's `/i` tag goes out, i.e.
    * strictly before the point of no return — so every round in which that secret is live is still
    * inside the timeout's reach.
    *
    * MEASURED IN MUTUALLY LIVE ROUNDS, not wall-clock rounds (offline-delegation.md §4.4): a round
    * counts only if this device ticked it AND a frame from the peer decrypted within the last
    * [[LivenessWindowRounds]]. An absence on either side therefore PAUSES an attempt instead of
    * timing it out — for at most [[PauseAllowanceRounds]] rounds, after which rounds count again, so
    * a peer that is gone for good still ends the attempt within `TimeoutRounds + PauseAllowanceRounds`
    * of this device's own ticks. */
  val TimeoutRounds: Long = 2000L

  /** How recently (in rounds) a frame from the peer must have decrypted for a round to count as
    * mutually live (offline-delegation.md §4.4). Covers a round trip under one-round read latency. */
  val LivenessWindowRounds: Long = 4L

  /** The pause allowance P (offline-delegation.md §4.4): how many of this device's own rounds an
    * attempt may spend paused, waiting for a silent peer, before rounds count toward
    * [[TimeoutRounds]] again. P = H + F: the delegation horizon H = 5,760 rounds (one day at 15 s)
    * plus the bundle refresh period F = 240 rounds, so an absence the provider can cover never times
    * out an attempt, while the KEM secret a silent peer strands stays resident for a bounded time. */
  val PauseAllowanceRounds: Long =
    Delegation.HorizonRounds.toLong + Delegation.RefreshEveryRounds.toLong

/** Engine → caller events (engine-api.md). No event ever carries key material. */
sealed trait EngineEvent
object EngineEvent:
  final case class BuddyConfirmed(pairId: String, safetyNumber: String) extends EngineEvent
  final case class MessageReceived(pairId: String, plaintext: String, at: Long) extends EngineEvent

  /** A sent-copy from one of the user's OWN other devices (design/multi-device.md §4.4): "I sent
    * `plaintext` to `contact`". Only ever emitted for a pair assigned as self; the same payload on
    * any other pair is dropped, so a contact cannot forge what the user sent. */
  final case class SentCopyReceived(pairId: String, contact: String, plaintext: String, at: Long)
      extends EngineEvent
  final case class Notified(roundId: Long) extends EngineEvent

  /** An introduction completed (multi-device.md §4.3): a new pair `pairId` with a device of
    * `contact` (or `"self"`, one of the user's own). On a contact's side this is the "Alice added a
    * device" notice, the check against an introduction the user didn't make. */
  final case class DeviceIntroduced(pairId: String, contact: String) extends EngineEvent

  /** An introduction message broke the authority rules and was dropped: a contact tried to name a
    * contact, or to make its device one of the user's own. `pairId` is the pair it arrived on. */
  final case class IntroductionRejected(pairId: String) extends EngineEvent
  final case class PrivacyStatus(backend: String, metadataPrivate: Boolean, label: String)
      extends EngineEvent

/** Result of `addBuddy` — the comparable safety number for out-of-band comparison. NEVER a private
  * key. `kemPublicKey`/`kemCiphertext`/`kemConfirmTag` are PUBLIC hybrid-KEM pairing-prekey material
  * (public key, ciphertext, and the responder's `/r` key-confirmation tag — none are secrets) the app
  * carries out of band to the peer: an initiator ⇒ `kemPublicKey`; a PQ responder ⇒ `kemCiphertext` +
  * `kemConfirmTag` (the responder's `"ks/pq-confirm/r"` tag — see `KeySchedule.pqConfirmTagResponder`).
  * All are absent on the classical (non-PQ) path. See [[Engine.addBuddy]]. */
final case class AddBuddyResult(
    pairId: String,
    safetyNumber: String,
    kemPublicKey: Option[Array[Byte]] = None,
    kemCiphertext: Option[Array[Byte]] = None,
    kemConfirmTag: Option[Array[Byte]] = None
)

/** Result of `confirmBuddy`. On the PQ INITIATOR completion path it carries `initiatorConfirmTag` —
  * the initiator's `"ks/pq-confirm/i"` tag (PUBLIC; see `KeySchedule.pqConfirmTagInitiator`) — which
  * the app relays out of band to the responder so the responder can constant-time verify it and ALSO
  * fail closed on KEM tampering (bidirectional confirmation, US7). Absent (`None`) on every other path
  * (responder completion, classical, mismatch). NEVER key material. */
final case class ConfirmResult(
    initiatorConfirmTag: Option[Array[Byte]] = None
)

/** Per-round client decision from the schedule (`tick`). `kind`/`retrieve` only — no payload. */
final case class RoundDecision(roundId: Long, carrier: Boolean, retrieve: Boolean)

/** A notify signal as it goes on the wire: the fixed-width label tag and the round-rotated bit. */
final case class RoundSignal(label: Array[Byte], bit: Int)

/** One round's operations for one device (offline-delegation.md §3.1): built by the device in
  * [[Engine.beginRound]] (live) or [[Engine.buildBundle]] (a precomputed slot), and executed by
  * whoever fronts the device — today the engine's own transport inside [[Engine.tick]], later the
  * provider. Exactly one write, one signal and one read: `signal` goes out if the write is accepted,
  * `fallbackSignal` (the decoy) if it is rejected, so a rejected write never announces mail that
  * isn't there. Every field has a fixed size whatever the round carries. PLAINTEXT until Phase 4
  * seals the write and read to the store enclave and the signal to the notify enclave. */
final case class RoundOps(
    roundId: Long,
    writeToken: Array[Byte],
    frame: Array[Byte],
    signal: RoundSignal,
    fallbackSignal: RoundSignal,
    readToken: Array[Byte]
)

/** What ran for a round (offline-delegation.md §3.1). `ranLive` = the device's own [[RoundOps]] from
  * `beginRound` ran (false: a bundle slot ran instead, or nothing did); `writeAccepted` = the store
  * took the write; `retrieved` = what the read returned. */
final case class RoundReceipt(
    roundId: Long,
    ranLive: Boolean,
    writeAccepted: Boolean,
    retrieved: Option[Array[Byte]]
)

/** A standing bundle (offline-delegation.md §3.3): one [[RoundOps]] slot per round in
  * `[fromRound, fromRound + slots.size)`, for the provider to run in rounds the device misses. */
final case class DelegationBundle(fromRound: Long, slots: Vector[RoundOps])

/** Non-secret observability for a pair's continuous-PQ rekey (design §7 Phase 3). Counters and a
  * FIXED abort reason only — never key material, never anything secret-dependent (Constitution II);
  * `lastAbort` is one of a closed set of literals. Deliberately NOT on the JSON/Dart boundary (no
  * `engine-api.md` contract change): this is engine-internal diagnostics and test observability.
  *
  * `epochsFolded` counts rekeys this side has COMMITTED; `ratchetFolds` counts folds the ratchet has
  * actually APPLIED to its root. They differ transiently by design: the committer arms its fold for
  * its NEXT root index, so it commits the rekey one DH step before the root actually folds. */
final case class RekeyStatus(
    epochsFolded: Int,
    ratchetFolds: Int,
    attempts: Int,
    aborts: Int,
    /** Inputs rejected while the attempt was held open past its point of no return — a forged frame
      * shows up here, not in `aborts`, because it must not be able to kill the attempt. */
    refusals: Int,
    inProgress: Boolean,
    /** The in-flight attempt's epoch id, or 0 when none. PUBLIC transport metadata (it rides the
      * control envelope), never key material. */
    currentEpoch: Int,
    /** The round the in-flight attempt opened on (-1 when none) — the base the `PqRekey
      * .TimeoutRounds` bound is measured from. A public round id, never key material. */
    attemptStartRound: Long,
    /** Whether the in-flight attempt has reached its epoch shared secret — a PHASE bit (which the
      * peer already knows from the traffic it sent us), not a fact about any key's bytes. */
    hasEpochSecret: Boolean,
    /** Whether this side has verified the peer's confirmation tag and queued its own response — the
      * `Confirming` state of design §8.2. Phase, not key material. */
    confirmExchanged: Boolean,
    /** Whether the in-flight attempt can still be torn down without risking a ONE-SIDED fold (see
      * `Engine.safeToAbort`). False once the peer is committed to folding at the anchor — the window
      * in which a timeout or a hostile envelope must NOT dismantle the attempt. */
    abortSafe: Boolean,
    /** TOTAL age in rounds of a STRANDED attempt — `roundId - startRound`, so it is `≥
      * PqRekey.TimeoutRounds` whenever it is nonzero (0 = not stranded). Named for what it holds:
      * this is the attempt's whole lifetime, not the excess over the timeout, because "this attempt
      * has been alive N rounds" is what a human diagnosing a stall wants next to `startRound`.
      *
      * Nonzero means this pair has STOPPED REKEYING and will not resume: its PQ post-compromise
      * window is no longer refreshing, though messaging is unaffected. With `lastAbort =
      * "pq_rekey_stranded"` this is the only observable for the §9-Q5 stranding residual. */
    strandedAttemptAgeRounds: Long,
    foldArmed: Boolean,
    stepsSinceFold: Int,
    /** ARQ heads this side opened on the rekey CHUNK lane, and the subset opened while content was
      * also queued. The second is the only observable that pins LANE ARBITRATION: chunk heads are
      * plentiful on an idle pair, where nothing is being arbitrated, so only a chunk head taken with
      * a non-empty outbox shows `ChunkScheduler.decide` preferring the rekey lane over pending
      * content (design §3.1 (a-ii)). Scheduling counts derived from queue occupancy — never key
      * material, and nothing the peer does not already learn from the frames it receives. */
    ctrlHeads: Int,
    ctrlHeadsOverContent: Int,
    lastAbort: String
)

/** Stateful engine instance. Single-threaded by contract (one engine per client session); the JS
  * runtime is single-threaded and the JVM tests drive it from one thread.
  *
  * `transport` is the optional PONG/PING backend (T032a). With `None` the engine is purely local
  * (schedule decisions only, no delivery) — the dev/bundle-less default. With a [[RoundTransport]],
  * `tick` submits queued frames, polls notifications (emitting `notified` before retrieval, FR-004),
  * and retrieves delivered frames (emitting `messageReceived`). `clientLabel` is this client's notify
  * aggregation label — opaque to the engine; the backend uses it to answer "mail for me?". */
final class Engine(
    transport: Option[RoundTransport] = None,
    clientLabel: Array[Byte] = Array.emptyByteArray
):
  private var book = BuddyBook.empty
  private val outbox = mutable.Map.empty[String, Vector[Array[Byte]]]

  /** Which contact each pair belongs to (design/multi-device.md §4.2). A contact is a person; a
    * pair is one of that person's devices. `None` (no entry) = a pair not yet assigned. Presentation
    * metadata only: it never changes what a pair puts on the wire. */
  private val contactOf = mutable.Map.empty[String, Engine.Contact]

  /** Introductions this device is RELAYING (multi-device.md §4.3), by hex id: the two pairs it asked,
    * and the public shares that have come back. It never holds a secret of the pair it introduces. */
  private final class OutIntro(val toX: String, val toY: String, var started: Long):
    var shareX: Array[Byte] = null
    var shareY: Array[Byte] = null
  private val introsOut = mutable.Map.empty[String, OutIntro]

  /** Introductions this device is TAKING PART in, by hex id: the pair the introducer used, the role
    * and peer it will pair with, the contact to file it under, and its ephemeral X25519 private key,
    * held only until the peer's share arrives (then wiped). */
  private final class InIntro(
      val via: String,
      val role: BuddyRole,
      val peerLabel: Array[Byte],
      val contact: Engine.Contact,
      val introducer: String, // hex of the introducer's label: races keep the smaller
      val priv: Array[Byte]
  )
  private val introsIn = mutable.Map.empty[String, InIntro]
  private var lastRound: Long = Long.MinValue // the round `beginRound` last ran, for intro expiry
  private val events = mutable.ArrayBuffer.empty[EngineEvent]
  // Per-buddy delivery runtime: the role fixes the token direction; counters are non-recurrent.
  private val runtime = mutable.Map.empty[String, BuddyRuntime]
  // Post-quantum pairing prekey (US7): an INITIATOR that opts into the PQ path generates a hybrid-KEM
  // keypair at `addBuddy` and DEFERS seeding its ratchet until the responder's ciphertext arrives at
  // `confirmBuddy`. Until then it parks the KEM SECRET key + the base content root here, keyed by
  // pairId. Both are secret byte arrays and are WIPED on completion, mismatch, removeBuddy, and any
  // error path (Constitution II) — the map is the only place an initiator's un-completed prekey secret
  // lives, so wiping on removal from it is the whole forward-secrecy boundary for this state.
  private val pendingPq = mutable.Map.empty[String, PendingPq]
  // Post-quantum pairing prekey (US7), RESPONDER side: a PQ responder `encaps`es and SEEDS its ratchet
  // at `addBuddy` but stays in a PENDING-confirm state — it does NOT emit `BuddyConfirmed` until it has
  // verified the INITIATOR's `"ks/pq-confirm/i"` tag. Until then it parks the EXPECTED initiator tag
  // (`KeySchedule.pqConfirmTagInitiator(rootP)`, precomputed while `rootP` is live) here, keyed by
  // pairId. This is the responder half of bidirectional confirmation: if an attacker swaps the
  // initiator's `kemPublicKey` in transit, the responder encapsulates to the wrong key, so the real
  // initiator can never reproduce this tag ⇒ the responder fails closed (`pq_confirm_failed`) instead
  // of a "confirmed-but-dead" pairing. Wiped on completion / removeBuddy / safety-number mismatch (a
  // tag mismatch RETAINS it for a legitimate retry). The parked tag is a one-way HMAC (not the seed),
  // but is wiped anyway for uniformity with every other pairing secret.
  private val pendingResponderTag = mutable.Map.empty[String, Array[Byte]]
  // Post-quantum pairing prekey (US7), INITIATOR side: after a successful `completePqInitiator` we
  // RETAIN the initiator's `"ks/pq-confirm/i"` tag (PUBLIC — a one-way HMAC, not the seed) keyed by
  // pairId, so a repeat `confirmBuddy(matched = true)` on an already-Confirmed PQ initiator can
  // IDEMPOTENTLY return the SAME `initiatorConfirmTag` (no re-seed, no duplicate `BuddyConfirmed`). The
  // tag is one-shot in the `ConfirmResult`; if the app loses it (crash, dropped wire response, UI
  // dismissal) the RESPONDER would otherwise be stranded in pending-confirm forever with no way to
  // recover the value it must verify. Wiped + removed on `removeBuddy` (the pairing is gone).
  private val completedInitiatorTag = mutable.Map.empty[String, Array[Byte]]
  // Per-session cover-traffic key + counter. Cover (carrier) writes go to fresh, random-looking
  // tokens derived from this key, so a carrier round's store write is indistinguishable from a real
  // one (FR-012 cover traffic). The key never leaves the engine.
  private val coverKey = random.Rand.bytes(32)
  private var coverCounter = 0L // send-path cover frames
  private var coverReadCounter = 0L // fetch-path cover reads
  // A per-client VOID notify label for decoy signals: every round the engine emits exactly one notify
  // signal (FR-012 at the notify layer), real to a peer or a decoy to this label, so the untrusted host
  // sees uniform signal-RPC volume. Nobody fetches this label, so a decoy bit set in its digest is
  // harmless. Derived from the cover key (never leaves the engine; opaque to the host inside a sealed
  // token). A fresh array per use so a transport can't retain/mutate it.
  private def voidNotifyLabel: Array[Byte] = RetrievalToken.derive(coverKey, "notify-void", "", 0L)

  // How many consumed ack-only chain positions each pair remembers (offline-delegation.md §4.5 rule 2).
  // Only the most recent matter: a peer re-presents its CURRENT cached ack, so a handful covers every
  // duplicate that can still arrive; older ones fall back to a re-ack, which by rule 1 costs no step.
  private val AckOnlyPositionsKept = 8

  private final class BuddyRuntime(val role: BuddyRole, contentRoot: Array[Byte]):
    // Stop-and-wait ARQ state (retry-safe-addressing.md, Stage 2). Addressing is now ROUND-DERIVED
    // (dirToken keyed by roundId, not a per-pair counter), so a reject/miss never recurs a token; the
    // head message is held and RETRANSMITTED each round under a fresh round token until the peer ACKs
    // it. The content sequence is engine-level (carried encrypted in the inner block, independent of
    // the ratchet's internal Ns).
    var nextSendSeq: Long = 0L // sequence to assign the NEXT new outgoing (head) message
    var headSeq: Long =
      ArqFrame.NoSeq // the in-flight head's sequence, or NoSeq if nothing in flight
    // The in-flight head's sealing material (offline-delegation.md §4.1). Each retransmit RE-SEALS it
    // under a fresh nonce: new bytes every round (no byte-identical repeat for the store or a provider
    // to count), the same chain position, and NO ratchet step — so an offline peer stays inside
    // MaxSkip. Re-encrypted (one step) only when the head changes or our ack (`highRecv`) advances,
    // both bounded by message count, not rounds. Retained pair #1 of the two §4.1 allows per buddy;
    // wiped by `clearHead` (head acked, abandoned or replaced; buddy removed).
    var headWire: DoubleRatchet.Retained = null
    var headWireAck: Long =
      ArqFrame.NoSeq // the highRecv baked into headWire (refresh the ack on change)
    def clearHead(): Unit =
      if headWire != null then headWire.wipe()
      headWire = null
    // The cached ACK-ONLY frame for the current `highRecv` (offline-delegation.md §4.5 rule 1): a
    // re-ack is a re-seal of it, never a fresh encrypt, so re-acking a peer's duplicates costs NO
    // chain step however many arrive. Retained pair #2; wiped by `clearAck` when `highRecv` advances,
    // when a content/control frame carries the ack instead, and on buddy removal.
    var ackWire: DoubleRatchet.Retained = null
    var ackWireAck: Long = ArqFrame.NoSeq // the highRecv baked into ackWire
    def clearAck(): Unit =
      if ackWire != null then ackWire.wipe()
      ackWire = null
    // Chain positions of the ack-only frames we have consumed (the last few): a re-sealed duplicate
    // of one is reported `Consumed` at the same position and must NOT make us owe an ack, or two
    // peers would bounce re-sealed acks at each other forever (§4.5 rule 2).
    val ackOnlySeen = mutable.ArrayDeque.empty[DoubleRatchet.Position]
    def noteAckOnly(p: DoubleRatchet.Position): Unit =
      ackOnlySeen.append(p)
      while ackOnlySeen.size > AckOnlyPositionsKept do ackOnlySeen.removeHead(): Unit
    var peerAcked: Long = ArqFrame.NoSeq // highest sequence the PEER has acknowledged from us
    var highRecv: Long =
      ArqFrame.NoSeq // highest sequence we have received (dedup + our outgoing ack)
    var ackOwed: Boolean = false // we were signaled by/received from the peer ⇒ owe it an ack
    // The last round in which a frame from this peer DECRYPTED (`Delivered`) — the liveness signal
    // the rekey timeout's mutually-live clock reads (offline-delegation.md §4.4). Duplicates
    // (`Consumed`) do not refresh it. `Long.MinValue` = never.
    var lastFrameRound: Long = Long.MinValue

    /** The pair is not yet OPEN for the peer: we are the initiator and have never received a frame
      * from the responder. A double-ratchet responder has no sending chain until the initiator's
      * first frame reaches it, so until then it cannot send at all — not even a reply to a message
      * it wants to send first. While unopened, the initiator keeps offering an ack-only frame in
      * slots that would otherwise carry cover (re-sealed, no chain step after the first), and stops
      * at the responder's first frame, which the responder sends once (see `onOpened`). */
    def unopened: Boolean = role == BuddyRole.Initiator && lastFrameRound == Long.MinValue
    // The CONTENT ratchet: the full DH double ratchet with header encryption (post-compromise
    // security). The initiator can send immediately; the responder's sending chain opens only once it
    // has received the initiator's first frame (initiator-sends-first; see DoubleRatchet/dh-ratchet.md
    // §5). It OWNS the 256-byte wire framing (header + message), replacing the old per-direction
    // symmetric chains. `contentRoot` is consumed synchronously here, then wiped by the caller.
    val ratchet: DoubleRatchet = role match
      case BuddyRole.Initiator => DoubleRatchet.initInitiator(contentRoot)
      case BuddyRole.Responder => DoubleRatchet.initResponder(contentRoot)

    // ---- Continuous-PQ periodic rekey (design/continuous-pq-ratchet.md §7 Phase 3) -------------
    /** ONE reassembler PER PAIR — `ChunkReassembler`'s stated contract, and its natural home. Its
      * key carries no pair id and its at-cap policy evicts the OLDEST pending transfer, which is
      * self-healing only while a SINGLE peer supplies every chunk (a peer can then evict just its
      * own stalled transfer). A reassembler shared across buddies would let one malicious peer evict
      * another buddy's live transfer — a cross-buddy denial of service. */
    val reassembler: ChunkReassembler = ChunkReassembler()

    /** Control frames awaiting transmission — the rekey's KEM chunks / confirm tags / epoch commit.
      * They ride the SAME stop-and-wait ARQ lane as content (one head in flight, retransmitted under
      * a fresh round token until acked); [[ChunkScheduler]] picks the lane when a new head opens. */
    var ctrl: Vector[CtrlItem] = Vector.empty
    var headIsCtrl: Boolean = false // does the in-flight head come from `ctrl` or the outbox?
    var sched: ChunkScheduler.State = ChunkScheduler.State.Initial
    var rekey: Option[RekeyAttempt] = None

    /** Heads opened on the CHUNK lane, and the subset of those opened while content was ALSO queued.
      * Counted at the single `ChunkScheduler.decide` call site, once per head — the same granularity
      * the policy is consulted at.
      *
      * The second counter exists because the first cannot state the property on its own: chunk heads
      * are trivially plentiful on an idle pair, where the scheduler spends idle rounds on chunks at
      * zero marginal cost and there is nothing to arbitrate against. Only a chunk head opened with a
      * non-empty outbox shows `decide` PREFERRING the rekey lane over pending content — the
      * `busyStride` half of the §3.1 (a-ii) policy, and the half a starvation bug would break.
      *
      * Both are counts of scheduling decisions. They are derived from queue occupancy, never from
      * key material, and they say nothing a peer does not already know from the frames it received. */
    var ctrlHeads: Int = 0
    var ctrlHeadsOverContent: Int = 0

    /** Content messages (sent + received) since the last committed fold — the cadence counter the
      * `PqRekey.StepCeiling` / `IdleMinSteps` trigger reads. Public metadata, never secret-derived. */
    var stepsSinceFold: Int = 0

    /** Lowest rekey epoch this side will still open. Monotonic and never reused, INCLUDING across a
      * failed attempt: reusing an aborted epoch would collide with that epoch's reassembler state
      * (a completed transfer's late-duplicate suppression would swallow the retry's chunks). */
    var nextRekeyEpoch: Int = 1
    var epochsFolded: Int = 0
    var rekeyAttempts: Int = 0
    var rekeyAborts: Int = 0

    /** Inputs REJECTED while the attempt was held past its point of no return (`safeToAbort`) —
      * distinct from `rekeyAborts` (attempts actually torn down). */
    var rekeyRefusals: Int = 0

    /** TOTAL age in rounds (`roundId - startRound`) of the current attempt once it is stranded;
      * 0 when not stranded. Surfaces the §9-Q5 stall that otherwise has no observable at all. */
    var strandedAttemptAgeRounds: Long = 0L
    var lastAbort: String = ""

    /** Release every rekey secret + buffer for this pair (buddy removal / rejected pairing). */
    /** Everything secret this runtime holds beyond the ratchet: rekey state and the two retained
      * (MK, HK) pairs (offline-delegation.md §4.1). Called wherever the runtime is dropped. */
    def wipeAll(): Unit =
      wipeRekey()
      clearHead()
      clearAck()

    def wipeRekey(): Unit =
      rekey.foreach(_.wipe())
      rekey = None
      ctrl = Vector.empty
      reassembler.abandonAll(): Unit
      ratchet.disarmEpochFold()

  /** Parked initiator PQ pairing-prekey state (see `pendingPq`). Holds the hybrid-KEM secret key and
    * the base content root — BOTH secret — until the responder's ciphertext arrives. Only ever an
    * INITIATOR's state (a responder seeds its ratchet synchronously at `addBuddy`), so the role is
    * implicit. `wipe()` zeroes both arrays in place; it is called when the parked state is CONSUMED
    * (successful completion), and on removeBuddy — never on a failed/retryable completion. */
  private final class PendingPq(
      val kemSecret: Array[Byte],
      val baseContentRoot: Array[Byte]
  ):
    def wipe(): Unit =
      Engine.this.wipe(kemSecret)
      Engine.this.wipe(baseContentRoot)

  /** A queued control frame. `Encoded` is ready bytes; `Commit` is materialized LATE — its anchor is
    * the ratchet position at the instant the frame's bytes are built, which the queue cannot know. */
  private enum CtrlItem(val epoch: Int):
    case Encoded(override val epoch: Int, bytes: Array[Byte]) extends CtrlItem(epoch)
    case Commit(override val epoch: Int) extends CtrlItem(epoch)

  /** One in-flight rekey attempt (design §8.2's `Rekeying`/`Confirming` states). Fresh per attempt —
    * the hybrid keypair is NEVER reused across epochs or retries (§4.4). */
  private final class RekeyAttempt(val epoch: Int, val startRound: Long):
    /** The 2464-byte hybrid keypair secret — INITIATOR only, and only until `decaps` (§4.4). It is
      * the one rekey secret that must survive the multi-round ciphertext transfer, which is exactly
      * why it is wiped the instant it has served (and on every abort/timeout path). */
    var kemSecret: Array[Byte] = null

    /** The 32-byte hybrid-KEM epoch shared secret, once known. Wiped at the fold or the abort. */
    var ss: Array[Byte] = null
    var confirmSent: Boolean = false // initiator: our /i tag is queued
    var commitQueued: Boolean = false // responder: our EPOCH_COMMIT is queued
    /** The POINT OF NO RETURN: set the instant this side puts its own confirmation tag on the wire
      * (`/r` for the responder, `/i` for the initiator). From here the attempt is never torn down —
      * see [[Engine.safeToAbort]] for why both sides need this and why it is the tag SEND, not its
      * ack, that draws the line. */
    var committed: Boolean = false

    /** Set once this attempt has outlived `PqRekey.TimeoutRounds` while past its point of no return
      * — i.e. it is being held for a peer that may never answer (see `maybeTimeoutRekey`). */
    var stranded: Boolean = false

    /** Mutually live rounds counted toward `PqRekey.TimeoutRounds`, and pause rounds spent waiting
      * for a silent peer (offline-delegation.md §4.4). Public counters, never key material. */
    var liveRounds: Long = 0L
    var pausedRounds: Long = 0L
    def wipe(): Unit =
      if kemSecret != null then Engine.this.wipe(kemSecret)
      kemSecret = null
      if ss != null then Engine.this.wipe(ss)
      ss = null

  private def peerRole(r: BuddyRole): BuddyRole = r match
    case BuddyRole.Initiator => BuddyRole.Responder
    case BuddyRole.Responder => BuddyRole.Initiator

  // Per-buddy notify bit derivation lives in `NotifyDigest` (one source of truth; tests use it too).
  // Fairness cursor: when several buddies signal the SAME round, rotate which one is served so no
  // (e.g. higher-pairId) buddy is starved under the one-read-per-round limit.
  private var recvCursor = 0L
  // Send-side fairness cursor: with one write per round, rotate which sending buddy is (re)transmitted
  // so a slow/offline peer's held head cannot monopolize the slot and starve the others.
  private var sendCursor = 0L
  private var openCursor = 0L // rotates opening frames across unopened pairs

  // A directional retrieval token: messages FROM `from` TO `to` in a given ROUND (T041c/retry-safe
  // addressing). Both parties derive the same token from the shared pair key + the (symmetric) role
  // pair + the public roundId. ROUND-DERIVED (not a per-pair counter): every wire write — real, cover,
  // retransmit — uses a fresh token, so a rejected submit or a missed/false-notified read can never
  // recur a token (GAP #2/#3). Sender and receiver rendezvous because notify is round-synchronized
  // (the sender signals round R; the receiver reads round R's token), and reliability comes from the
  // ARQ retransmit-until-acked rather than from the store persisting a fixed-counter slot.
  private def dirToken(
      pairKey: Array[Byte],
      from: BuddyRole,
      to: BuddyRole,
      roundId: Long
  ): Array[Byte] =
    RetrievalToken.derive(pairKey, from.toString, to.toString, roundId)

  // Frame-content encryption (T042 + the DH double ratchet). A wire frame is exactly the store's 256
  // bytes; the per-buddy `DoubleRatchet` owns the layout — nonce(12) ‖ AEAD(HK, header) ‖ AEAD(MK,
  // inner) — sealing both the encrypted DH header (so the store cannot link a chain's frames) and the
  // message. The plaintext block it seals per message is `DoubleRatchet.InnerSize` (so `sendMessage`
  // pads to that). The retrieval token + notify bit still derive from the retained `addrKey` (a
  // separate root); the content root is wiped, and each DH step mixes a fresh secret (PCS).

  // Stop-and-wait ARQ framing lives in [[ArqFrame]] (pure + unit-tested): the ratchet inner block is
  // [ackSeq(8)][msgSeq(8)][padded message], encrypted inside the ratchet so the store never sees it.
  // The message region is the remaining bytes.
  private val MsgPayloadInner =
    ArqFrame.PayloadBytes // padded-message region (InnerSize - 16 = 156B)

  /** Padded-empty payload for an ack-only frame (no message; the frame just carries the ackSeq). */
  private def emptyPayload: Array[Byte] =
    Frame.pad(Array.emptyByteArray, MsgPayloadInner).toOption.get

  /** Zero a key buffer in place (cross-platform; the forward-secrecy boundary depends on wiping old
    * key material so it cannot be recovered from memory). */
  private def wipe(a: Array[Byte]): Unit =
    var i = 0
    while i < a.length do
      a(i) = 0.toByte
      i += 1

  /** A cover (carrier) wire frame: 256 uniformly-random bytes. A real ratchet frame is a random nonce
    * followed by AEAD ciphertext+tag, which is computationally indistinguishable from random — so a
    * random block is a perfect cover (FR-012), byte-indistinguishable in size and entropy. */
  private def coverFrame(): Array[Byte] = random.Rand.bytes(DoubleRatchet.WireSize)

  // ==== Continuous post-quantum rekey — the state machine (design/continuous-pq-ratchet.md §7 =====
  //      Phase 3; states + transitions per §8.2; sequence per §8.1).
  //
  // Shape (roles are the PAIRING roles, so the cadence has exactly one driver and no rekey race):
  //
  //   INITIATOR                                             RESPONDER
  //   trigger (§3.3 (c)) ─ fresh hybrid keypair (§4.4)
  //   ── KEM_CHUNK(e, PUB) × 9 ──────────────────────────▶  encaps ⇒ (ct, ss)
  //   decaps ⇒ ss;  WIPE the 2464-B keypair secret  ◀────── KEM_CHUNK(e, CT) × 8, then
  //   verify /r tag (constant time) ─ mismatch ⇒ ABORT ◀───  KEM_CONFIRM(e, /r)
  //   ── KEM_CONFIRM(e, /i) ─────────────────────────────▶  verify /i (constant time) ⇒ else ABORT
  //   fold at `anchor`, wipe ss             ◀───────────── ARM fold @ own next root index, then
  //                                                         EPOCH_COMMIT(e, anchor), wipe ss
  //
  // Every frame above is an ORDINARY ARQ message inside the MK-sealed inner block: same 256-byte
  // wire frame, same encrypted header, no size change (§5 / G2 / FR-012). Ordering, retransmit,
  // dedup are the existing stop-and-wait ARQ's job (§3.1) — nothing new is invented here.
  //
  // WHY THE FOLD CANNOT SIMPLY BE "FOLD MY CURRENT ROOT". The peers share ONE root chain but are
  // never on the same root at the same time (see `DoubleRatchet.rootIndex`), so the fold is anchored
  // to a root INDEX. The committer arms its own NEXT index; the receiver of that frame sits on
  // exactly that index once it has processed the frame, and re-checks it before folding. The
  // ratchet's own structure gates this: the committer CANNOT advance past its anchor until the peer
  // has received the commit, because it only advances on a new peer ratchet key, which the peer only
  // mints after processing a frame — and stop-and-wait leaves the commit as the committer's only
  // in-flight frame. That is the doc's "gated liveness", enforced by construction rather than hoped
  // for.
  //
  // CONFIRM-BEFORE-COMMIT (§4.2, ML-KEM implicit rejection). Both per-direction tags are verified
  // constant-time BEFORE any ratchet state moves, so a tampered/mismatched epoch secret is refused
  // with an explicit reason and leaves the pre-rekey epoch fully usable — never a "confirmed but
  // dead" fork, never a stripped prior hardening. The tags are keyed on the hybrid-KEM shared secret
  // (`HMAC(ss, "dr/pq-epoch-confirm/{i,r}")`), which is what §4.2 specifies as amended for Phase 3 —
  // `RK_epoch` is unavailable at tag time for the reason in the paragraph above, and the bindings it
  // would have carried come from the authenticated MK-sealed chain the tags ride, `ss` being fresh
  // per attempt (§4.4), and the explicit, re-checked `EPOCH_COMMIT.anchor`. See `EpochKdf`'s object
  // doc and design §4.2 for the full argument.

  /** Fold-cadence trigger (design §3.3 option (c)): the `PqRekey.StepCeiling` ceiling, taken
    * OPPORTUNISTICALLY earlier on a round this pair would otherwise spend on a cover write — where
    * a rekey costs zero marginal frames (§3.1 (a-i)). Initiator-driven only. */
  private def maybeStartRekey(pid: String, rt: BuddyRuntime, roundId: Long): Unit =
    val idle =
      outbox.get(pid).forall(_.isEmpty) && rt.ctrl.isEmpty && rt.headSeq == ArqFrame.NoSeq
    val due = rt.stepsSinceFold >= PqRekey.StepCeiling ||
      (idle && rt.stepsSinceFold >= PqRekey.IdleMinSteps)
    if due then startRekey(rt, roundId)

  /** Open an attempt: a FRESH hybrid keypair (§4.4 — never reused across epochs or retries) whose
    * public key is chunked onto the control lane. The epoch id is monotonic and never re-used. */
  private def startRekey(rt: BuddyRuntime, roundId: Long): Unit =
    val epoch = rt.nextRekeyEpoch
    rt.nextRekeyEpoch += 1
    rt.reassembler.abandonBefore(epoch): Unit // stale attempts' buffers are reclaimed in bulk
    val generated =
      try Right(HybridKem.keypair())
      catch case _: Throwable => Left(())
    generated match
      case Left(_) => noteAbort(rt, "pq_rekey_keygen_failed")
      case Right((kemPub, kemSecret)) =>
        ChunkStream.chunk(epoch, BuddyRole.Initiator, ChunkStream.Part.Pub, kemPub) match
          case Left(_) =>
            wipe(kemSecret)
            noteAbort(rt, "pq_rekey_chunk_failed")
          case Right(frames) =>
            val a = RekeyAttempt(epoch, roundId)
            a.kemSecret = kemSecret
            rt.rekey = Some(a)
            rt.rekeyAttempts += 1
            rt.ctrl = rt.ctrl ++ frames.map(f => CtrlItem.Encoded(epoch, f))

  /** Responder side of the same admission: the initiator drives, so a PUB chunk for a fresh epoch
    * opens our attempt. */
  private def beginResponderAttempt(rt: BuddyRuntime, epoch: Int, roundId: Long): Unit =
    rt.rekey = Some(RekeyAttempt(epoch, roundId))
    rt.rekeyAttempts += 1
    rt.nextRekeyEpoch = epoch + 1
    rt.reassembler.abandonBefore(epoch): Unit

  private def noteAbort(rt: BuddyRuntime, reason: String): Unit =
    rt.rekeyAborts += 1
    rt.lastAbort = reason // a fixed literal from a closed set — nothing attacker-controlled echoed

  /** May this attempt still be torn down without stranding or diverging the peer?
    *
    * This is the two-phase-commit question, and getting it wrong is silent, so the reasoning is
    * spelled out. The line is drawn where each side PUTS ITS OWN CONFIRMATION TAG ON THE WIRE:
    *
    *   - The INITIATOR cannot abort once its `/i` tag is SENT — not once it is ACKED. The responder
    *     commits on RECEIVING that tag, and the ack proving receipt can be lost while the tag itself
    *     was delivered. So from the moment it goes out the responder may already be committed;
    *     aborting would wipe the `ss` needed when the commit lands ⇒ the responder folds, we do not
    *     ⇒ silent divergence.
    *   - The RESPONDER cannot abort once its `/r` tag is SENT — for the mirror reason. The initiator
    *     sends `/i` (and commits) only in response to `/r`, so from the moment `/r` is out the
    *     initiator may be committed and waiting for a commit that an abort here would never send.
    *     Drawing the responder's line any later — at the EPOCH_COMMIT, say — leaves a real race: a
    *     responder that timed out while the initiator's `/i` was still in flight would strand that
    *     initiator forever, holding `ss` and unable to rekey again.
    *
    * Because `/i` can only follow `/r`, the responder is always already holding when the initiator
    * commits, so neither side can be stranded by the other. What stays resident past the line is 32
    * bytes of `ss`. The 2464-byte keypair secret that §4.4's bounded timeout exists for is wiped the
    * instant `decaps` returns — strictly before `/i` goes out — so every round in which THAT secret
    * is live remains inside the timeout's reach, which is what the doc requires.
    *
    * Residual, stated honestly (design §9 open question 5, "epoch-fold liveness under stranding"):
    * if the peer disappears past this line the attempt is held open for the pair's lifetime, so that
    * pair stops rekeying (its PQ post-compromise window stops being refreshed). Messaging is
    * unaffected — the ratchet is untouched. Stuck-but-correct is the right trade against diverged,
    * and it is the honest state of the art for a two-general commit; a resynchronization handshake
    * is deliberately left to a later phase rather than faked here. */
  private def safeToAbort(rt: BuddyRuntime, a: RekeyAttempt): Boolean = !a.committed

  /** Abort an attempt and route back to the PRE-REKEY epoch (design §8.2): every secret wiped, the
    * epoch's reassembly buffers released, its queued control frames dropped — and NOTHING about a
    * previously completed fold touched, so a failed rekey can never strip earlier PQ hardening. The
    * attempt id is already consumed, so a retry uses a fresh epoch.
    *
    * Past the point of no return this REFUSES to tear the attempt down (see [[safeToAbort]]) and
    * only rejects the offending input, keeping the attempt alive. Fail-closed is preserved either
    * way — nothing folds on a bad input, which is the security property — and holding is strictly
    * better: only a malicious or broken peer can prompt an abort there (an honest one has verified
    * the same `ss`), so tearing down would let a single forged frame both strand the peer and deny
    * the pair every future rekey. The genuine tag can still arrive and complete the epoch. */
  private def abortRekey(rt: BuddyRuntime, reason: String): Unit =
    rt.rekey match
      case Some(a) if !safeToAbort(rt, a) =>
        rt.lastAbort = reason // the specific fail-closed reason; the ATTEMPT survives
        rt.rekeyRefusals += 1
      case Some(a) =>
        a.wipe()
        rt.reassembler.abandon(a.epoch): Unit
        // Drop only THIS epoch's queued control frames: a COMPLETED epoch's EPOCH_COMMIT may still
        // be in flight, and its peer folds on it, so it must keep retransmitting.
        val headDropped = rt.headIsCtrl && rt.ctrl.headOption.exists(_.epoch == a.epoch)
        rt.ctrl = rt.ctrl.filterNot(_.epoch == a.epoch)
        if headDropped then
          rt.headSeq = ArqFrame.NoSeq // an unacked, abandoned head: the next head takes a fresh seq
          rt.clearHead()
          rt.headIsCtrl = false
        rt.rekey = None
        noteAbort(rt, reason)
      case None => noteAbort(rt, reason)

  /** Bounded attempt lifetime (§4.4) — but never past the point of no return (see `safeToAbort`).
    *
    * Called once per tick, so it only ever sees rounds this device actually ran. The clock is
    * paused-but-bounded (offline-delegation.md §4.4): the round counts toward `TimeoutRounds` if a
    * frame from the peer decrypted within `LivenessWindowRounds`, or once the attempt has spent its
    * `PauseAllowanceRounds`; otherwise it is spent from that allowance. Only `Delivered` frames
    * refresh liveness — a peer's re-sealed duplicates never decrypt, so a peer that silently gave up
    * still runs the clock down. The branches are on public counters only (Constitution II). */
  private def maybeTimeoutRekey(rt: BuddyRuntime, roundId: Long): Unit =
    rt.rekey.foreach { a =>
      val peerRecentlyLive = rt.lastFrameRound != Long.MinValue &&
        roundId - rt.lastFrameRound <= PqRekey.LivenessWindowRounds
      if peerRecentlyLive || a.pausedRounds >= PqRekey.PauseAllowanceRounds then a.liveRounds += 1
      else a.pausedRounds += 1
      val overdue = a.liveRounds > PqRekey.TimeoutRounds
      if safeToAbort(rt, a) then
        if overdue then abortRekey(rt, "pq_rekey_timeout")
      else if overdue then
        // STRANDED (design §9 open question 5). Past the point of no return we deliberately never
        // tear an attempt down, so a peer that disappears here leaves this attempt — and its 32-byte
        // `ss` — resident for the pair's lifetime. The real cost is silent: `maybeStartRekey` is
        // gated on `rekey.isEmpty`, so THIS PAIR STOPS REKEYING FOREVER and its PQ post-compromise
        // window simply never refreshes again. Messaging is unaffected (the ratchet is untouched),
        // which is why holding still beats diverging — but the condition must be REPORTABLE rather
        // than only inferable from `epochsFolded` never advancing.
        //
        // `lastAbort` is written ONCE, on the transition into the stall — not every round. It is the
        // only diagnostic surface here, so re-stamping it each tick would clobber any later
        // fail-closed reason (a forged frame's `pq_rekey_confirm_failed`, say) within one round and
        // hide it forever. The age below keeps counting, so "how long" stays live either way.
        if !a.stranded then
          a.stranded = true
          rt.lastAbort = "pq_rekey_stranded"
        rt.strandedAttemptAgeRounds = roundId - a.startRound
    }

  /** The rekey is done on this side: wipe `ss`, reclaim stale reassembly, restart the cadence. */
  private def completeRekey(rt: BuddyRuntime, a: RekeyAttempt): Unit =
    a.wipe()
    rt.rekey = None
    rt.strandedAttemptAgeRounds = 0L // a stranded attempt that finally landed is no longer stranded
    rt.reassembler.abandonBefore(a.epoch + 1): Unit
    rt.stepsSinceFold = 0
    rt.epochsFolded += 1
    if a.epoch >= rt.nextRekeyEpoch then rt.nextRekeyEpoch = a.epoch + 1

  /** Route one decoded-as-control ARQ payload. Fail-closed throughout: an envelope we cannot decode,
    * or one that speaks in OUR role (reflection), aborts the attempt rather than being ignored. */
  private def onControl(rt: BuddyRuntime, payload: Array[Byte], roundId: Long): Unit =
    ChunkStream.decode(payload) match
      case Left(_) => abortRekey(rt, "pq_rekey_bad_envelope")
      case Right(env) =>
        // Anti-reflection: the peer may only ever speak in the PEER's role — mirroring the
        // per-direction domain separation of the confirm tags themselves.
        val role = env match
          case c: ChunkStream.Envelope.KemChunk => c.role
          case c: ChunkStream.Envelope.KemConfirm => c.role
          case c: ChunkStream.Envelope.EpochCommit => c.role
        if role != peerRole(rt.role) then abortRekey(rt, "pq_rekey_role_reflected")
        else
          env match
            case c: ChunkStream.Envelope.KemChunk => onKemChunk(rt, c, roundId)
            case ChunkStream.Envelope.KemConfirm(e, _, tag) => onKemConfirm(rt, e, tag)
            case ChunkStream.Envelope.EpochCommit(e, _, anchor) => onEpochCommit(rt, e, anchor)

  private def onKemChunk(rt: BuddyRuntime, c: ChunkStream.Envelope.KemChunk, roundId: Long): Unit =
    // A fresh epoch is admitted only when no fold is still ARMED-but-unapplied: `armEpochFold`
    // refuses a second pending fold, so admitting one here would only reach `ctrlHeadBytes` and
    // abort. The previous fold lands on this pair's next DH step, so the initiator's retry (a fresh
    // epoch) is admitted a step later — self-healing rather than a churn of doomed attempts. The
    // initiator's own trigger carries the same guard.
    val fresh = rt.role == BuddyRole.Responder && c.part == ChunkStream.Part.Pub &&
      c.epoch >= rt.nextRekeyEpoch && !rt.ratchet.epochFoldArmed
    if fresh then
      rt.rekey match
        case Some(a) if !safeToAbort(rt, a) => () // past the point of no return: never abandoned
        case Some(_) =>
          abortRekey(rt, "pq_rekey_superseded")
          beginResponderAttempt(rt, c.epoch, roundId)
        case None => beginResponderAttempt(rt, c.epoch, roundId)
    rt.rekey match
      case Some(a) if a.epoch == c.epoch =>
        rt.reassembler.feed(c) match
          case Left(_) => abortRekey(rt, "pq_rekey_chunk_rejected") // fail closed, retryable
          case Right(None) => () // buffered, or an exact duplicate
          case Right(Some(done)) => onKemObject(rt, a, done)
      case _ => () // no attempt at this epoch (a stale duplicate): ignore, mutate nothing

  private def onKemObject(
      rt: BuddyRuntime,
      a: RekeyAttempt,
      done: ChunkReassembler.Completed
  ): Unit =
    (rt.role, done.part) match
      case (BuddyRole.Responder, ChunkStream.Part.Pub) =>
        val encapsed =
          try Right(HybridKem.encaps(done.bytes))
          catch case _: Throwable => Left(()) // malformed / low-order peer key
        encapsed match
          case Left(_) => abortRekey(rt, "pq_rekey_bad_pubkey")
          case Right((ct, ss)) =>
            ChunkStream.chunk(a.epoch, BuddyRole.Responder, ChunkStream.Part.Ct, ct) match
              case Left(_) =>
                wipe(ss)
                abortRekey(rt, "pq_rekey_chunk_failed")
              case Right(frames) =>
                a.ss = ss
                // Our `/r` tag goes out with these chunks ⇒ the initiator may answer with `/i` and
                // commit at any time after this, so this attempt is now ours to see through.
                a.committed = true
                val tag = EpochKdf.epochConfirmTagResponder(ss) // PUBLIC: a one-way HMAC of `ss`
                rt.ctrl = rt.ctrl ++ frames.map(f => CtrlItem.Encoded(a.epoch, f)) :+
                  CtrlItem.Encoded(
                    a.epoch,
                    ChunkStream.encode(
                      ChunkStream.Envelope.KemConfirm(a.epoch, BuddyRole.Responder, tag)
                    )
                  )
      case (BuddyRole.Initiator, ChunkStream.Part.Ct) =>
        if a.kemSecret == null then abortRekey(rt, "pq_rekey_no_keypair")
        else
          val recovered =
            try Right(HybridKem.decaps(done.bytes, a.kemSecret))
            catch
              case _: Throwable => Left(())
          // §4.4 "wipe on completion": the 2464-byte keypair secret has served its ONE purpose, so
          // it dies here — on the failure path too, before anything else can throw past it. This is
          // also what makes the post-commit window safe to leave un-timed-out (see PqRekey).
          wipe(a.kemSecret)
          a.kemSecret = null
          recovered match
            case Left(_) => abortRekey(rt, "pq_rekey_decaps_failed")
            case Right(ss) => a.ss = ss
      case _ => abortRekey(rt, "pq_rekey_unexpected_object")

  /** Key confirmation (§4.2), constant-time and BEFORE any state mutation — the ML-KEM
    * implicit-rejection defense: `decaps` silently returns a pseudo-random secret on a tampered
    * same-length ciphertext, so without this an epoch would fold into a dead, PQ-stripped fork. */
  private def onKemConfirm(rt: BuddyRuntime, epoch: Int, tag: Array[Byte]): Unit =
    rt.rekey match
      case Some(a) if a.epoch != epoch => () // stale duplicate for another epoch: ignore
      case Some(a) if a.ss == null => abortRekey(rt, "pq_rekey_out_of_order")
      case Some(a) =>
        rt.role match
          case BuddyRole.Initiator =>
            // The RESPONDER's `/r` tag. `equalsCT` — no secret-dependent early exit, exactly as the
            // pairing-time confirmation does (`completePqInitiator`).
            if !token.RetrievalToken.equalsCT(EpochKdf.epochConfirmTagResponder(a.ss), tag) then
              abortRekey(rt, "pq_rekey_confirm_failed")
            else if !a.confirmSent then
              a.confirmSent = true
              // Our `/i` tag goes on the wire ⇒ the responder may commit on receiving it, so from
              // here we must stay able to fold (see `safeToAbort`).
              a.committed = true
              rt.ctrl = rt.ctrl :+ CtrlItem.Encoded(
                epoch,
                ChunkStream.encode(
                  ChunkStream.Envelope
                    .KemConfirm(epoch, BuddyRole.Initiator, EpochKdf.epochConfirmTagInitiator(a.ss))
                )
              )
          case BuddyRole.Responder =>
            // The INITIATOR's `/i` tag. On a match BOTH sides have now proven the same `ss`, so we
            // may commit — the anchor itself is chosen later, when the frame is actually built.
            if !token.RetrievalToken.equalsCT(EpochKdf.epochConfirmTagInitiator(a.ss), tag) then
              abortRekey(rt, "pq_rekey_confirm_failed")
            else if !a.commitQueued then
              a.commitQueued = true
              rt.ctrl = rt.ctrl :+ CtrlItem.Commit(epoch)
      case None => () // no attempt: a stale duplicate, ignore

  /** The initiator's fold point. Having just processed the committer's frame this side sits on
    * exactly the committer's anchor, so the fold is applied HERE, atomically, and only after the
    * anchor re-check — a mismatch refuses rather than folding at the wrong chain position. */
  private def onEpochCommit(rt: BuddyRuntime, epoch: Int, anchor: Int): Unit =
    rt.rekey match
      case Some(a) if a.epoch != epoch => () // stale duplicate
      case Some(a) if rt.role != BuddyRole.Initiator || a.ss == null || !a.confirmSent =>
        abortRekey(rt, "pq_rekey_out_of_order")
      case Some(a) =>
        // THE ANCHOR CHECK. Having just processed the committer's frame we sit on exactly its
        // anchor; anything else means folding here would land at a different chain position — the
        // silent divergence the explicit anchor exists to turn into an error. Refuse the frame; the
        // attempt is past its point of no return, so it is held (an honest commit may still arrive)
        // and NOTHING is folded either way.
        if anchor != rt.ratchet.rootIndex || !rt.ratchet.armEpochFold(anchor, a.ss) then
          abortRekey(rt, "pq_rekey_anchor_mismatch")
        else completeRekey(rt, a)
      case None => ()

  /** Bytes for the control head, materializing an `EPOCH_COMMIT` at the LAST possible moment: its
    * anchor must be the ratchet position of the frame actually going out, and the root may have
    * advanced since the commit was queued. Arming here is this side's point of no return. */
  private def ctrlHeadBytes(rt: BuddyRuntime): Option[Array[Byte]] =
    rt.ctrl.headOption.flatMap {
      case CtrlItem.Encoded(_, bytes) => Some(bytes)
      case CtrlItem.Commit(epoch) =>
        rt.rekey match
          case Some(a) if a.epoch == epoch && a.ss != null =>
            val anchor =
              rt.ratchet.rootIndex + 1 // our NEXT root = the peer's root after this frame
            if !rt.ratchet.armEpochFold(anchor, a.ss) then
              // Defensive: the ratchet refused the arm (today only possible with an earlier fold
              // still armed-but-unapplied). RELEASE THE ARQ SLOT but KEEP the Commit queued: the
              // pending fold lands on this pair's next DH step, after which the retry succeeds.
              // Without the release, `headSeq` stays consumed and `headWire` stays null, so every
              // later round re-enters here, is refused again — past the point of no return
              // `abortRekey` only records a refusal — and emits a cover write instead: the pair
              // would stop sending content permanently, and since it then sends nothing, the peer
              // never takes the DH step that would have cleared the pending fold. A silent,
              // permanent stall. (The sibling `case _` below releases the slot for the same reason,
              // but DROPS its item — that one is unretryable, this one is.)
              releaseCtrlHeadSlot(rt)
              abortRekey(rt, "pq_rekey_anchor_unreachable")
              None
            else
              val bytes =
                ChunkStream.encode(ChunkStream.Envelope.EpochCommit(epoch, rt.role, anchor))
              completeRekey(rt, a) // `ss` is now inside the armed fold; wipe our copy
              Some(bytes)
          case _ =>
            // Defensive: a Commit with no live attempt behind it. Unreachable today (an abort drops
            // its own epoch's queued frames, and only one Commit is ever queued per attempt), but it
            // MUST drop the item explicitly rather than lean on `abortRekey` — with no attempt to
            // tear down that call would leave this Commit at the queue head, and the head would be
            // re-materialized, re-refused and re-dropped every round, wedging the pair on cover
            // writes forever.
            if rt.ctrl.nonEmpty then rt.ctrl = rt.ctrl.drop(1)
            releaseCtrlHeadSlot(rt)
            abortRekey(rt, "pq_rekey_commit_stale")
            None
    }

  /** Release the in-flight control head's ARQ slot WITHOUT touching the queue, so the next round
    * makes a fresh lane decision (and can re-materialize the same item). Every path that declines to
    * produce bytes for a control head MUST call this: `headSeq` is already consumed by then and
    * `headWire` is null, so leaving them set makes the round emit a cover write and the next round
    * re-enter the same declining branch — forever.
    *
    * The abandoned sequence number is harmless: `ArqFrame.isNewMessage` only requires a STRICTLY
    * increasing `msgSeq`, so a gap costs the peer's dedup nothing. */
  private def releaseCtrlHeadSlot(rt: BuddyRuntime): Unit =
    rt.headSeq = ArqFrame.NoSeq
    rt.clearHead()
    rt.headIsCtrl = false

  /** Test seam (offline-delegation.md §4.1): how many retained (MK, HK) pairs this buddy holds right
    * now — 0, 1 or 2 (the in-flight head's, the cached ack-only frame's). A count, never key
    * material; 0 for an unknown or removed pair. Lets the wipe table be checked from outside. */
  private[engine] def retainedKeyPairsForTest(pairId: String): Int =
    runtime
      .get(pairId)
      .fold(0)(rt => Seq(rt.headWire, rt.ackWire).count(r => r != null && r.isLive))

  /** Test seam (offline-delegation.md §3.4): this buddy's sending-chain message number — public, it
    * is in every header. Lets a test check how many ratchet steps an operation took. -1 if unknown. */
  private[engine] def sendIndexForTest(pairId: String): Int =
    runtime.get(pairId).fold(-1)(_.ratchet.sendIndex)

  /** Per-pair, non-secret rekey diagnostics (tests + engine observability). */
  def rekeyStatus(pairId: String): Option[RekeyStatus] =
    runtime.get(pairId).map { rt =>
      RekeyStatus(
        epochsFolded = rt.epochsFolded,
        ratchetFolds = rt.ratchet.epochFoldsApplied,
        attempts = rt.rekeyAttempts,
        aborts = rt.rekeyAborts,
        refusals = rt.rekeyRefusals,
        inProgress = rt.rekey.isDefined,
        currentEpoch = rt.rekey.map(_.epoch).getOrElse(0),
        attemptStartRound = rt.rekey.map(_.startRound).getOrElse(-1L),
        hasEpochSecret = rt.rekey.exists(_.ss != null),
        confirmExchanged = rt.rekey.exists(a => a.confirmSent || a.commitQueued),
        abortSafe = rt.rekey.exists(a => safeToAbort(rt, a)),
        strandedAttemptAgeRounds =
          if rt.rekey.exists(_.stranded) then rt.strandedAttemptAgeRounds else 0L,
        foldArmed = rt.ratchet.epochFoldArmed,
        stepsSinceFold = rt.stepsSinceFold,
        ctrlHeads = rt.ctrlHeads,
        ctrlHeadsOverContent = rt.ctrlHeadsOverContent,
        lastAbort = rt.lastAbort
      )
    }

  /** TEST SEAM (`private[engine]`, never on the JSON/Dart boundary): feed one already-decrypted
    * control envelope into this pair's rekey state machine, exactly as the receive path does.
    *
    * It exists because the fail-closed branches it drives are — by construction — unreachable from
    * the network: control envelopes ride INSIDE the MK-sealed inner block, so a store or an active
    * network attacker cannot forge or tamper with one (a corrupted frame simply fails the ratchet
    * AEAD and is dropped as a carrier, never reaching here). Only a MALICIOUS or BUGGY PEER can
    * present a bad envelope. That is precisely the residual §4.2 defends against (ML-KEM's implicit
    * rejection makes a bad ciphertext "succeed" silently), so those branches must be tested — and a
    * narrow seam is the honest way to reach them, rather than leaving them asserted-but-unexercised.
    *
    * Returns false for an unknown pair. Feeds the REAL handler — no test-only logic exists below. */
  private[engine] def injectControlForTest(
      pairId: String,
      envelope: Array[Byte],
      roundId: Long
  ): Boolean =
    runtime.get(pairId) match
      case None => false
      case Some(rt) =>
        onControl(rt, envelope, roundId)
        true

  /** The current build privacy status. Dev backend ⇒ not private ⇒ the mandatory dev label. */
  def privacyStatus: EngineEvent.PrivacyStatus =
    // The label reflects the ACTUAL backend (T058): a local-only engine (no transport) is dev; a
    // connected engine surfaces its transport's attestation-gated status, so the UI shows
    // `METADATA PRIVATE` only against a real, attested enclave backend (Constitution IV/IX).
    val s = transport
      .map(_.privacyStatus)
      .getOrElse(Privacy.BuildPrivacyStatus(Privacy.Backend.Dev, attestationPassed = false))
    EngineEvent.PrivacyStatus(s.backend.toString, s.metadataPrivate, s.label)

  /** Drain events emitted since the last call (engine → Dart event stream). */
  def drainEvents(): Seq[EngineEvent] =
    val out = events.toVector
    events.clear()
    out

  private def emit(e: EngineEvent): Unit = events += e

  /** Run the add-friend handshake. Derives `pairId`/`safetyNumber`/`pairKey` from the shared
    * secret (symmetric), records a Pending relationship, and returns ONLY the comparable values —
    * the derived `pairKey` never leaves the engine.
    *
    * ==Post-quantum pairing prekey (US7, Option A)==
    * Optionally layers a hybrid-KEM (X25519+ML-KEM-768) prekey exchange whose shared secret is folded
    * into the INITIAL content root via `KeySchedule.pqContentRoot`, WITHOUT touching the DH ratchet:
    *   - '''Initiator''' with `initiatePqPrekey = true`: generate `(kemPub, kemSecret)`, park the
    *     secret + base content root in `pendingPq`, DEFER ratchet seeding, and return `kemPublicKey`
    *     for the app to send to the peer out of band. The relationship is Pending with no runtime yet.
    *   - '''Responder''' given `initiatorKemPublicKey`: `encaps` to it, mix the shared secret into the
    *     content root, seed the ratchet NOW, and return `kemCiphertext` + the responder's `/r` confirm
    *     tag for the app to return to the initiator. It stays in a PENDING-confirm state (parks the
    *     expected initiator `/i` tag) and does NOT emit `BuddyConfirmed` until `confirmBuddy` verifies
    *     the initiator's tag — so a `kemPublicKey` swapped in transit makes it fail closed rather than
    *     confirm a dead ratchet (bidirectional confirmation). The KEM shared secret is wiped after mixing.
    *   - '''Classical (legacy / local-only)''': no KEM material ⇒ seed the ratchet from the classical
    *     content root exactly as before. This path is NON-PQ (the pairing seed is only as strong as
    *     the classical OOB secret); a PQ pairing must instead flow KEM material on both sides.
    *
    * ==PQ-intent binding (US7, strip-downgrade defense)==
    * `pqRequired` is the authenticated out-of-band pairing intent ("this pairing MUST be
    * post-quantum"). BOTH sides set it from the SAME OOB agreement. It does two things:
    *   - '''Fail closed on a stripped key''': a '''RESPONDER''' with `pqRequired = true` but NO
    *     `initiatorKemPublicKey` is refused (`pq_prekey_required`) rather than seeding a classical
    *     pairing — so an attacker who STRIPS the initiator's `kemPublicKey` from the OOB delivery can no
    *     longer silently demote a responder that expected PQ. An '''INITIATOR''' with `pqRequired = true`
    *     IMPLIES `initiatePqPrekey` (the PQ prekey path), so it can never accidentally seed a classical
    *     pairing under a PQ intent.
    *   - '''Bind intent to the authenticated channel''': `pqRequired` is folded (domain-separated) into
    *     the `Handshake` derivation (see `Handshake.init`), so a MITM who flips the intent bit on one
    *     side makes the two sides derive DIFFERENT `pairId`/`safetyNumber` ⇒ the out-of-band safety
    *     number comparison fails. Backward compat: `pqRequired = false` leaves the derivation
    *     byte-identical to the classical pairing.
    *
    * HONEST LABELING (Constitution IV): even on the PQ path this hardens ONLY the initial content
    * root; the ongoing per-message X25519 DH ratchet stays classical (see `KeySchedule.pqContentRoot`
    * / the engine-api doc). `kemPublicKey`/`kemCiphertext` are PUBLIC; no private key leaves the
    * engine. A PQ pairing does NOT silently downgrade — once an initiator opts in, `confirmBuddy`
    * requires the ciphertext (fail closed). */
  def addBuddy(
      sharedSecret: Array[Byte],
      role: BuddyRole,
      peerNotifyLabel: Array[Byte] = Array.emptyByteArray,
      initiatorKemPublicKey: Option[Array[Byte]] = None,
      initiatePqPrekey: Boolean = false,
      pqRequired: Boolean = false
  ): Either[EngineError, AddBuddyResult] =
    // A `pqRequired` INITIATOR MUST take the PQ prekey path — imply it (the cleaner of the two options
    // in the design: `pqRequired` semantically demands PQ, so opting into the prekey is the intent, not
    // an error). A responder never generates a prekey; its PQ path is driven by `initiatorKemPublicKey`.
    val wantInitiatorPq = initiatePqPrekey || (role == BuddyRole.Initiator && pqRequired)
    if sharedSecret.isEmpty then Left(EngineError("invalid_arg", "shared secret required"))
    // Reject inconsistent PQ argument combinations BEFORE the handshake — never silently drop KEM
    // material into a non-PQ (classical) pairing (fail closed):
    //   - an Initiator is never given a peer KEM public key (it generates its own);
    //   - a Responder that sets `pqPrekey` must also supply the initiator's KEM public key to encaps to.
    else if role == BuddyRole.Initiator && initiatorKemPublicKey.isDefined then
      Left(EngineError("invalid_arg", "initiator must not be given a KEM public key"))
    // STRIP-DOWNGRADE DEFENSE (fail closed): a responder that expected PQ (`pqRequired = true`) but
    // received NO `initiatorKemPublicKey` refuses rather than seeding a classical pairing. This is the
    // key removal an attacker performs to silently demote the responder to non-PQ; with the intent bound
    // to the (authenticated) OOB pairing, its absence is now detectable and terminal. Checked BEFORE the
    // `pqPrekey` arg-consistency guard below so that when `pqRequired` is set, a stripped key ALWAYS
    // surfaces as `pq_prekey_required` (the "peer's PQ key was stripped" UX) — even if a caller also
    // (mis)set the initiator-only `pqPrekey` flag on the responder, which would otherwise win invalid_arg.
    else if role == BuddyRole.Responder && pqRequired && initiatorKemPublicKey.isEmpty then
      Left(
        EngineError("pq_prekey_required", "PQ intent set but no initiator KEM public key arrived")
      )
    else if role == BuddyRole.Responder && initiatePqPrekey && initiatorKemPublicKey.isEmpty then
      Left(EngineError("invalid_arg", "responder pqPrekey requires the initiator KEM public key"))
    else
      // Bind the PQ intent into the derivation (domain-separated; byte-identical when false), so a MITM
      // flipping the bit on one side yields a mismatching safety number (OOB comparison fails).
      val init = Handshake.init(sharedSecret, pqRequired)
      // Forward-secrecy root split: derive the retained addressing root (tokens + notify bit) and the
      // content-chain root, then WIPE the raw pair key so the content root is not recomputable from
      // anything we keep. `addrKey` cannot derive `contentRoot` (different HMAC branch).
      val addrKey = KeySchedule.addrKey(init.pairKey)
      val contentRoot = KeySchedule.contentRoot(init.pairKey)
      wipe(init.pairKey)
      // `peerNotifyLabel` is the label the PEER fetches under (so we can fire their "mail waiting" when
      // we send them a real frame). Empty ⇒ local-only for this buddy. Cloned so the caller's array
      // can't mutate our copy.
      val rel =
        BuddyRelationship(
          init.pairId,
          init.safetyNumber,
          BuddyState.Pending,
          addrKey,
          peerNotifyLabel.clone()
        )
      (role, initiatorKemPublicKey) match
        case (BuddyRole.Responder, Some(peerPub)) =>
          addResponderPq(init, rel, addrKey, contentRoot, peerPub)
        case (BuddyRole.Initiator, _) if wantInitiatorPq =>
          addInitiatorPq(init, rel, addrKey, contentRoot)
        case _ =>
          addClassical(init, rel, addrKey, contentRoot, role)

  /** Classical (non-PQ) add: seed the ratchet immediately from the content root, as before. */
  private def addClassical(
      init: Handshake.PairInit,
      rel: BuddyRelationship,
      addrKey: Array[Byte],
      contentRoot: Array[Byte],
      role: BuddyRole
  ): Either[EngineError, AddBuddyResult] =
    book.add(rel) match
      case Right(nb) =>
        book = nb
        runtime(init.pairId) = BuddyRuntime(role, contentRoot) // seeds the per-direction chains
        wipe(contentRoot) // chains are seeded; the content root must not linger
        Right(AddBuddyResult(init.pairId, init.safetyNumber)) // no key material
      case Left(reason) =>
        wipe(contentRoot)
        wipe(addrKey) // not retained in a relationship on this path either
        // reason is a fixed, non-secret string ("duplicate buddy" / "pair cap 2051 reached").
        Left(EngineError("add_failed", reason))

  /** PQ responder add: `encaps` to the initiator's hybrid public key, fold the shared secret into the
    * content root, seed the responder ratchet NOW, and return the ciphertext + the responder's `/r`
    * confirmation tag. The responder stays in a PENDING-confirm state (no `BuddyConfirmed` yet): it
    * PARKS the expected initiator `/i` tag and defers final confirmation until `confirmBuddy` verifies
    * the initiator's tag — so a `kemPublicKey` swapped in transit makes the responder fail closed
    * rather than confirm a dead ratchet (bidirectional confirmation, US7). `encaps` runs (and can
    * reject a malformed/low-order peer key) BEFORE any book mutation, so a bad key adds nothing. */
  private def addResponderPq(
      init: Handshake.PairInit,
      rel: BuddyRelationship,
      addrKey: Array[Byte],
      contentRoot: Array[Byte],
      peerPub: Array[Byte]
  ): Either[EngineError, AddBuddyResult] =
    val encapsed =
      try Right(HybridKem.encaps(peerPub))
      catch case _: Throwable => Left(EngineError("pq_prekey_failed", "invalid KEM public key"))
    encapsed match
      case Left(err) =>
        wipe(contentRoot); wipe(addrKey)
        Left(err)
      case Right((ct, ss)) =>
        // Mix the KEM secret into the content root, then wipe the KEM secret + the base root in a
        // `finally` so both are zeroed even if the mixing throws; only the PQ-hardened seed (`rootP`,
        // itself wiped after seeding) reaches the ratchet.
        val rootP =
          try KeySchedule.pqContentRoot(contentRoot, ss)
          finally
            wipe(ss)
            wipe(contentRoot)
        // Both confirmation tags, derived BEFORE `rootP` is consumed/wiped. PUBLIC (domain-separated
        // HMACs of the root that leak nothing about the seed):
        //   - `confirmTag` (the responder's `/r` tag) travels to the initiator, which verifies it.
        //   - `expectedInitTag` (the initiator's `/i` tag) is PARKED so the responder can constant-time
        //     verify the initiator's returned tag before it confirms (fail closed on a `kemPublicKey`
        //     tampered in transit — the real initiator's `rootP`, hence its tag, would then differ).
        val confirmTag = KeySchedule.pqConfirmTagResponder(rootP)
        val expectedInitTag = KeySchedule.pqConfirmTagInitiator(rootP)
        book.add(rel) match
          case Right(nb) =>
            book = nb
            try runtime(init.pairId) = BuddyRuntime(BuddyRole.Responder, rootP)
            finally wipe(rootP) // chains seeded; the PQ content root must not linger
            // Park the expected initiator tag; the responder stays Pending until it verifies it.
            pendingResponderTag(init.pairId) = expectedInitTag
            Right(
              AddBuddyResult(
                init.pairId,
                init.safetyNumber,
                kemCiphertext = Some(ct),
                kemConfirmTag = Some(confirmTag)
              )
            )
          case Left(reason) =>
            wipe(rootP); wipe(addrKey); wipe(expectedInitTag)
            Left(EngineError("add_failed", reason))

  /** PQ initiator add: generate a hybrid-KEM keypair, PARK the secret + base content root, and DEFER
    * ratchet seeding until the responder's ciphertext arrives at `confirmBuddy`. Returns the public
    * key for out-of-band delivery. No runtime/ratchet exists for this buddy until completion. */
  private def addInitiatorPq(
      init: Handshake.PairInit,
      rel: BuddyRelationship,
      addrKey: Array[Byte],
      contentRoot: Array[Byte]
  ): Either[EngineError, AddBuddyResult] =
    // Generate the keypair BEFORE any book mutation (mirrors addResponderPq's encaps-first ordering),
    // so a generation failure adds nothing to unwind.
    val generated =
      try Right(HybridKem.keypair())
      catch case _: Throwable => Left(EngineError("pq_prekey_failed", "prekey generation failed"))
    generated match
      case Left(err) =>
        wipe(contentRoot); wipe(addrKey)
        Left(err)
      case Right((kemPub, kemSecret)) =>
        book.add(rel) match
          case Right(nb) =>
            book = nb
            // `kemSecret` + `contentRoot` ownership transfers to the parked state (wiped when the
            // prekey is consumed on completion, or on removeBuddy).
            pendingPq(init.pairId) = PendingPq(kemSecret, contentRoot)
            Right(AddBuddyResult(init.pairId, init.safetyNumber, kemPublicKey = Some(kemPub)))
          case Left(reason) =>
            wipe(kemSecret); wipe(contentRoot); wipe(addrKey)
            Left(EngineError("add_failed", reason))

  /** Confirm/reject a pairing after the out-of-band safety-number comparison. On match, emits
    * `buddyConfirmed`; on mismatch the relationship is removed and nothing is established.
    *
    * ==Bidirectional PQ key confirmation (US7)==
    * Confirmation is BIDIRECTIONAL — BOTH sides fail closed on any KEM tampering. The role is fixed by
    * which parked state exists for `pairId`:
    *   - '''INITIATOR''' (parked KEM secret): the responder's `kemCiphertext` + `kemConfirmTag` (the
    *     `/r` tag) are delivered HERE. On match the ciphertext is `decaps`-ed, folded into the content
    *     root, the responder's `/r` tag is constant-time verified, the deferred ratchet is seeded, and
    *     the result carries the initiator's own `/i` tag (`initiatorConfirmTag`) for the app to relay
    *     back to the responder.
    *   - '''RESPONDER''' (parked expected `/i` tag; ratchet already seeded at addBuddy): the initiator's
    *     `initiatorConfirmTag` is delivered HERE and constant-time verified against the parked expected
    *     tag. Only on a match does the responder emit `BuddyConfirmed` — a `kemPublicKey` swapped in
    *     transit yields a mismatching tag and is refused (`pq_confirm_failed`), so the responder never
    *     lands in a confirmed-but-dead state.
    *   - '''CLASSICAL''' (no parked state, ratchet seeded at addBuddy): confirm/reject as before.
    *
    * A repeat matched `confirmBuddy` on an ALREADY-completed PQ initiator is IDEMPOTENT: it re-returns
    * the same `initiatorConfirmTag` (the tag is retained, PUBLIC) WITHOUT re-seeding or re-emitting
    * `BuddyConfirmed`, so an app that lost the first `ConfirmResult` can still recover the value the
    * responder must verify (otherwise the responder would be stranded in pending-confirm).
    *
    * Fail closed — a matched PQ pairing missing the required tag(s) is refused (`pq_prekey_required`;
    * it must not silently downgrade to the classical seed), and a tag mismatch is refused
    * (`pq_confirm_failed`) with the parked state RETAINED so a legitimate retry can complete. On a
    * safety-number mismatch the parked secret/tag is wiped and nothing is established. */
  def confirmBuddy(
      pairId: String,
      matched: Boolean,
      kemCiphertext: Option[Array[Byte]] = None,
      kemConfirmTag: Option[Array[Byte]] = None,
      initiatorConfirmTag: Option[Array[Byte]] = None
  ): Either[EngineError, ConfirmResult] =
    pendingPq.get(pairId) match
      case Some(pending) =>
        if !matched then
          pending.wipe()
          pendingPq.remove(pairId)
          book.confirm(pairId, matched) match
            case Right(nb) => book = nb; Right(ConfirmResult())
            case Left(reason) => Left(EngineError("confirm_failed", reason))
        else
          (kemCiphertext, kemConfirmTag) match
            case (Some(ct), Some(tag)) => completePqInitiator(pairId, pending, ct, tag)
            case _ =>
              Left(
                EngineError(
                  "pq_prekey_required",
                  "responder KEM ciphertext and confirmation tag required to confirm"
                )
              )
      case None if matched && completedInitiatorTag.contains(pairId) =>
        // Idempotent replay: this PQ initiator already completed (prekey consumed, ratchet seeded,
        // BuddyConfirmed already emitted). Re-return the SAME /i tag WITHOUT re-seeding or re-emitting,
        // so an app that lost the first ConfirmResult can still relay it to the responder. A COPY is
        // handed back so the caller cannot mutate our retained value.
        Right(ConfirmResult(initiatorConfirmTag = completedInitiatorTag.get(pairId).map(_.clone())))
      case None =>
        pendingResponderTag.get(pairId) match
          case Some(expectedInitTag) =>
            completePqResponder(pairId, expectedInitTag, matched, initiatorConfirmTag)
          case None =>
            // Classical/legacy: no parked PQ state; the ratchet was seeded at addBuddy. Any stray KEM
            // material is ignored here — only a parked PQ role consumes one.
            book.confirm(pairId, matched) match
              case Right(nb) =>
                if matched then
                  // Defense in depth (fail closed): a matched confirm MUST have a seeded ratchet — the
                  // classical path seeds one at addBuddy. A Pending relationship with NO runtime and NO
                  // parked prekey is an un-completed PQ initiator (its prekey was aborted); refuse
                  // rather than confirm a buddy that could never send/receive. This also blocks any path
                  // where a PQ initiator could reach a silent non-PQ (classical) confirm.
                  if !runtime.contains(pairId) then
                    Left(EngineError("pq_prekey_required", "pairing not ready to confirm"))
                  else
                    book = nb
                    book
                      .get(pairId)
                      .foreach(r => emit(EngineEvent.BuddyConfirmed(r.pairId, r.safetyNumber)))
                    Right(ConfirmResult())
                else
                  // Mismatch is terminal (relationship now Removed): drop the buddy's runtime + outbox so
                  // no seeded ratchet lingers past the rejected pairing (parallels removeBuddy's cleanup).
                  book = nb
                  runtime
                    .remove(pairId)
                    .foreach(_.wipeAll()) // rekey secrets + buffers + retained (MK, HK) pairs
                  outbox.remove(pairId)
                  Right(ConfirmResult())
              case Left(reason) => Left(EngineError("confirm_failed", reason))

  /** Complete an initiator PQ pairing prekey: `decaps` the responder's ciphertext, fold the recovered
    * shared secret into the base content root (identically to the responder's `encaps` path, so both
    * sides seed a byte-identical ratchet), KEY-CONFIRM against the responder's `/r` tag, then seed the
    * deferred initiator ratchet, confirm, and RETURN the initiator's own `/i` tag for the app to relay
    * back to the responder (which verifies it before it confirms — bidirectional confirmation, US7).
    *
    * ==Key confirmation (the ML-KEM implicit-rejection defense)==
    * ML-KEM `decaps` does NOT throw on a tampered SAME-LENGTH ciphertext — it silently returns a
    * pseudo-random secret. Without an explicit check, a tampered `kemCiphertext`/`kemPublicKey` would
    * "succeed", emit `buddyConfirmed`, and seed a ratchet that can never interoperate (a confirmed-but-
    * dead pairing that also strips the PQ hardening — the safety numbers still match). So we recompute
    * our own tag from our `rootP` and CONSTANT-TIME compare it (`RetrievalToken.equalsCT`, no
    * secret-dependent early exit) to the responder's `expectedTag` BEFORE any state change. Because
    * `rootP` depends on the KEM shared secret, ANY tamper ⇒ different `rootP` ⇒ different tag ⇒
    * explicit `pq_confirm_failed`, fail closed.
    *
    * ==Failure-before-mutation ordering==
    * The tag check runs, then the (pure) `book.confirm` is validated BEFORE the `BuddyRuntime` is
    * constructed and `book` committed — so a failure never leaves a Confirmed relationship with no
    * runtime, nor a throwaway ratchet holding un-wiped keys.
    *
    * The transient secrets `ss` (KEM shared secret) and `rootP` (seed) are ALWAYS wiped in `finally`.
    * The parked `pending` is wiped + removed ONLY on a successful completion — on ANY failure (bad
    * ciphertext, tag mismatch, `book.confirm` refusal) it is RETAINED so a corrected retry can still
    * complete. `removeBuddy` wipes the parked state if the app abandons the pairing instead. */
  private def completePqInitiator(
      pairId: String,
      pending: PendingPq,
      ct: Array[Byte],
      expectedTag: Array[Byte]
  ): Either[EngineError, ConfirmResult] =
    var ss: Array[Byte] = null
    var rootP: Array[Byte] = null
    try
      ss = HybridKem.decaps(ct, pending.kemSecret)
      rootP = KeySchedule.pqContentRoot(pending.baseContentRoot, ss)
      // Verify the responder's `/r` key-confirmation tag FIRST (constant time). A mismatch means the KEM
      // material was tampered (or is for a different peer): reject, retain the parked prekey, seed/
      // confirm nothing.
      if !token.RetrievalToken.equalsCT(KeySchedule.pqConfirmTagResponder(rootP), expectedTag) then
        Left(EngineError("pq_confirm_failed", "KEM key confirmation failed"))
      else
        // The initiator's own `/i` tag — the responder will constant-time verify it before IT confirms,
        // so both sides fail closed. Computed while `rootP` is live (it is wiped in the `finally`). It is
        // a one-way HMAC of the root (PUBLIC), returned to the caller to relay out of band.
        val initiatorTag = KeySchedule.pqConfirmTagInitiator(rootP)
        // `book.confirm` is PURE (returns a new book, no mutation), so validate it BEFORE constructing
        // the ratchet: on a refusal we never build a throwaway `BuddyRuntime` that would strand live,
        // un-wiped ratchet keys (root/chain/header + a fresh X25519 private) with no erasure
        // (Constitution II) — and never leave a Confirmed relationship with no runtime.
        book.confirm(pairId, matched = true) match
          case Right(nb) =>
            // Seed the deferred initiator ratchet now that confirm is committed-to (only an
            // initiator's prekey is ever parked — see PendingPq).
            val rt = BuddyRuntime(BuddyRole.Initiator, rootP)
            book = nb
            runtime(pairId) = rt
            book
              .get(pairId)
              .foreach(r => emit(EngineEvent.BuddyConfirmed(r.pairId, r.safetyNumber)))
            // Success: the parked prekey is consumed — wipe + remove it now.
            pending.wipe()
            pendingPq.remove(pairId)
            // Retain a COPY of the /i tag (PUBLIC) so a repeat confirm can idempotently re-return it if
            // the app lost the ConfirmResult — otherwise `rootP`/the prekey are wiped and it is gone.
            completedInitiatorTag(pairId) = initiatorTag.clone()
            Right(ConfirmResult(initiatorConfirmTag = Some(initiatorTag)))
          case Left(reason) =>
            Left(EngineError("confirm_failed", reason)) // retain pending for a legitimate retry
    catch case _: Throwable => Left(EngineError("pq_prekey_failed", "prekey completion failed"))
    finally
      if ss != null then wipe(ss)
      if rootP != null then wipe(rootP)

  /** Complete a RESPONDER PQ pairing: the responder already `encaps`ed + seeded its ratchet at
    * `addBuddy` and parked the EXPECTED initiator `/i` tag. Here it constant-time verifies the
    * initiator's returned `initiatorConfirmTag` against that parked value before emitting
    * `BuddyConfirmed`, so a `kemPublicKey` tampered in transit (⇒ the real initiator's tag differs)
    * makes the responder fail closed instead of confirming a dead ratchet (bidirectional confirmation).
    *
    * Fail closed — a matched confirm WITHOUT the initiator tag is refused (`pq_prekey_required`), and a
    * tag mismatch is refused (`pq_confirm_failed`) with the parked tag RETAINED for a legitimate retry.
    * The ratchet is already seeded, so there is no runtime to construct; the tag check runs BEFORE the
    * (pure) `book.confirm` is committed. On a safety-number mismatch (`matched == false`) the pairing is
    * terminal: the parked tag is wiped and the seeded runtime/outbox dropped. */
  private def completePqResponder(
      pairId: String,
      expectedInitTag: Array[Byte],
      matched: Boolean,
      initiatorConfirmTag: Option[Array[Byte]]
  ): Either[EngineError, ConfirmResult] =
    if !matched then
      // Safety-number mismatch is terminal: wipe the parked tag and drop the seeded ratchet + outbox so
      // nothing lingers past the rejected pairing (parallels the classical-mismatch/removeBuddy cleanup).
      book.confirm(pairId, matched = false) match
        case Right(nb) =>
          book = nb
          runtime
            .remove(pairId)
            .foreach(_.wipeAll()) // rekey secrets + buffers + retained (MK, HK) pairs
          outbox.remove(pairId)
          wipe(expectedInitTag)
          pendingResponderTag.remove(pairId)
          Right(ConfirmResult())
        case Left(reason) => Left(EngineError("confirm_failed", reason))
    else
      initiatorConfirmTag match
        case None =>
          Left(EngineError("pq_prekey_required", "initiator confirmation tag required to confirm"))
        case Some(gotTag) =>
          // Constant-time verify the initiator's tag FIRST (before any book mutation). A mismatch ⇒ the
          // KEM material was tampered (e.g. a swapped initiator `kemPublicKey`): reject and RETAIN the
          // parked tag so a legitimate retry can complete.
          if !token.RetrievalToken.equalsCT(gotTag, expectedInitTag) then
            Left(EngineError("pq_confirm_failed", "KEM key confirmation failed"))
          else
            // `book.confirm` is pure — validate it, then commit + emit. The ratchet was already seeded
            // at addBuddy, so there is no throwaway runtime to strand on a refusal.
            book.confirm(pairId, matched = true) match
              case Right(nb) =>
                book = nb
                book
                  .get(pairId)
                  .foreach(r => emit(EngineEvent.BuddyConfirmed(r.pairId, r.safetyNumber)))
                wipe(expectedInitTag)
                pendingResponderTag.remove(pairId)
                Right(ConfirmResult())
              case Left(reason) =>
                Left(EngineError("confirm_failed", reason)) // retain the parked tag for a retry

  /** Remove a buddy. Stops future delivery (FR-018) without leaking prior existence — no event. Any
    * parked (un-completed) PQ pairing-prekey secret for this pair is wiped here too. */
  def removeBuddy(pairId: String): Either[EngineError, Unit] =
    book.remove(pairId) match
      case Right(nb) =>
        book = nb
        outbox.remove(pairId)
        contactOf.remove(pairId)
        introsIn.filterInPlace { (_, i) =>
          if i.via == pairId then wipe(i.priv)
          i.via != pairId
        }
        introsOut.filterInPlace((_, o) => o.toX != pairId && o.toY != pairId)
        runtime
          .remove(pairId)
          .foreach(_.wipeAll()) // rekey secrets + buffers + retained (MK, HK) pairs
        pendingPq.remove(pairId).foreach(_.wipe())
        pendingResponderTag.remove(pairId).foreach(wipe)
        completedInitiatorTag.remove(pairId).foreach(wipe)
        Right(())
      case Left(reason) => Left(EngineError("remove_failed", reason))

  /** Frame + enqueue a message for the next round to a confirmed buddy. Returns the queue depth;
    * never echoes the plaintext (Constitution II). Real delivery is layered on the backend. */
  def sendMessage(pairId: String, plaintext: String): Either[EngineError, Int] =
    confirmed(pairId).flatMap(_ => enqueue(pairId, Engine.textPayload(plaintext)))

  /** File `pairId` under the contact `name` (design/multi-device.md §4.2): one of that person's
    * devices. Re-assigning moves it. */
  def assignContact(pairId: String, name: String): Either[EngineError, Unit] =
    if name.isEmpty then Left(EngineError("invalid_arg", "contact name must not be empty"))
    else
      val c = Engine.Contact.Named(name)
      val names = contactOf.valuesIterator.collect { case Engine.Contact.Named(n) => n }.toSet
      for
        _ <- confirmed(pairId)
        _ <- Either.cond(
          names(name) || names.size < Buddy.MaxBuddies,
          (),
          EngineError("contact_limit", "contact limit reached")
        )
        _ <- roomFor(pairId, c, Buddy.MaxDevices)
      yield contactOf(pairId) = c

  /** Mark `pairId` as a pair with one of the user's OWN other devices (the self contact). Only a
    * self pair delivers sent-copies. */
  def assignSelf(pairId: String): Either[EngineError, Unit] =
    for
      _ <- confirmed(pairId)
      _ <- roomFor(pairId, Engine.Contact.Self, Buddy.MaxDevices - 1) // this device is the 4th
    yield contactOf(pairId) = Engine.Contact.Self

  /** Can `pairId` join `c` without exceeding `max` devices? Re-assigning a pair already there is. */
  private def roomFor(pairId: String, c: Engine.Contact, max: Int): Either[EngineError, Unit] =
    val others = contactOf.count((pid, cc) => cc == c && pid != pairId)
    Either.cond(others < max, (), EngineError("device_limit", "device limit reached"))

  /** Contact name → its pair ids; the self contact under [[Engine.SelfContact]]. Presentation only. */
  def contacts: Map[String, Set[String]] =
    contactOf.toSeq
      .groupMap {
        case (_, Engine.Contact.Self) => Engine.SelfContact
        case (_, Engine.Contact.Named(n)) => n
      }(_._1)
      .view
      .mapValues(_.toSet)
      .toMap

  /** Introduce our sibling (the device at the end of `siblingPair`, a self pair) to the device at the
    * end of `targetPair` (a contact's device, or another sibling), multi-device.md §4.3. We only relay
    * the two devices' public X25519 shares, so we never learn the new pair's secret. The two
    * `INTRO`s are queued together or not at all. */
  def introduce(siblingPair: String, targetPair: String): Either[EngineError, Unit] =
    def label(pid: String) = book.get(pid).map(_.peerNotifyLabel).filter(_.nonEmpty)
    for
      _ <- confirmed(siblingPair)
      _ <- confirmed(targetPair)
      _ <- Either.cond(
        siblingPair != targetPair && contactOf.get(siblingPair).contains(Engine.Contact.Self),
        (),
        EngineError("invalid_arg", "the first pair must be one of your own devices")
      )
      xLabel <- label(siblingPair).toRight(
        EngineError("invalid_arg", "no notify label for that pair")
      )
      yLabel <- label(targetPair).toRight(
        EngineError("invalid_arg", "no notify label for that pair")
      )
      yContact <- contactOf
        .get(targetPair)
        .toRight(EngineError("unknown_contact", "that pair is not filed under a contact"))
      id = random.Rand.bytes(Engine.IntroIdBytes)
      nameForX = yContact match
        case Engine.Contact.Self => Engine.SelfContact
        case Engine.Contact.Named(n) => n
      // Y learns X's contact from the pair the INTRO arrives on, unless that is a self pair.
      nameForY = if yContact == Engine.Contact.Self then Engine.SelfContact else ""
      toX <- Engine.introPayload(id, BuddyRole.Initiator, yLabel, nameForX)
      toY <- Engine.introPayload(id, BuddyRole.Responder, xLabel, nameForY)
    yield
      enqueuePadded(siblingPair, toX)
      enqueuePadded(targetPair, toY)
      introsOut(Engine.hex(id)) = OutIntro(siblingPair, targetPair, lastRound)

  /** Introduction private keys this device holds right now (multi-device.md §4.3 Erasure): only while
    * it takes part in an introduction whose peer share hasn't arrived. An introducer holds none. */
  def introSecretsHeld: Int = introsIn.size

  /** The notify label of the device at the other end of `pairId`, if known. */
  def peerLabelOf(pairId: String): Option[Array[Byte]] =
    book.get(pairId).map(_.peerNotifyLabel.clone()).filter(_.nonEmpty)

  /** The notify labels of the devices this device has a confirmed pair with. */
  def pairedLabels: Seq[Array[Byte]] =
    book.relationships.collect {
      case r if r.state == BuddyState.Confirmed && r.peerNotifyLabel.nonEmpty =>
        r.peerNotifyLabel.clone()
    }.toSeq

  /** Send `plaintext` to every device of contact `name`, and a sent-copy to each of the user's own
    * other devices (design/multi-device.md §4.4). Each copy is a separate head on its own pair, so no
    * two share bytes or tokens. All or nothing: if any copy can't be framed, nothing is queued.
    * Returns how many copies were queued. */
  def sendToContact(name: String, plaintext: String): Either[EngineError, Int] =
    val targets = pairsOf(Engine.Contact.Named(name))
    val siblings = pairsOf(Engine.Contact.Self)
    if targets.isEmpty then
      Left(EngineError("unknown_contact", "no confirmed device for that contact"))
    else
      for
        text <- Engine.textPayload(plaintext)
        copy <- Engine.sentCopyPayload(name, plaintext)
      yield
        targets.foreach(enqueuePadded(_, text))
        siblings.foreach(enqueuePadded(_, copy))
        targets.size + siblings.size

  private def pairsOf(c: Engine.Contact): Seq[String] =
    contactOf
      .collect {
        case (pid, `c`) if book.get(pid).exists(_.state == BuddyState.Confirmed) => pid
      }
      .toSeq
      .sorted

  private def confirmed(pairId: String): Either[EngineError, Unit] =
    book.get(pairId) match
      case Some(r) if r.state == BuddyState.Confirmed => Right(())
      case _ => Left(EngineError("unknown_pair", "no confirmed buddy for that pair"))

  private def enqueue(
      pairId: String,
      padded: Either[EngineError, Array[Byte]]
  ): Either[EngineError, Int] =
    padded.map(enqueuePadded(pairId, _))

  private def enqueuePadded(pairId: String, fr: Array[Byte]): Int =
    val q = outbox.getOrElse(pairId, Vector.empty) :+ fr
    outbox(pairId) = q
    q.size

  /** Advance the client schedule by one round. Emits exactly one shape-identical plan: a real
    * frame if one is queued (for any buddy), else a carrier — the decision never reveals which.
    * Returns the (carrier?, retrieve) decision; the frame bytes stay inside the engine.
    *
    * With a [[RoundTransport]] this round also: submits the queued frame under its directional
    * retrieval token, polls "mail waiting?" and emits `notified` BEFORE retrieving (FR-004), then
    * retrieves any delivered frames and emits `messageReceived`. With no transport none of that
    * happens (the local-only default). */
  def tick(roundId: Long): Either[EngineError, RoundDecision] =
    val nextReal = outbox.collectFirst { case (pid, q) if q.nonEmpty => (pid, q) }
    // We only consume the plan's `kind`/`retrieve`/`roundId`; its built frame is UNUSED (the wire
    // frame is the encrypted one from `encryptFrame` below). So pass an empty sentinel payload to get
    // the Real-vs-Carrier decision without unpadding the real plaintext or building a stray frame.
    val plannerPayload = Option.when(nextReal.isDefined)(Array.emptyByteArray)
    Schedule.planRound(roundId, plannerPayload) match
      case Right(plan) =>
        val carrier: Boolean = transport match
          case None =>
            // Local-only: consume the queued frame (no delivery) — preserves prior behavior.
            nextReal.foreach { case (pid, q) => dropHead(pid, q) }
            plan.kind == Schedule.FrameKind.Carrier
          case Some(t) =>
            // Round-derived addressing has no write/read barrier within a round, so we WRITE under this
            // round's token (`roundId`) but READ the PREVIOUS round's writes (`roundId - 1`), which are
            // guaranteed complete — a one-round delivery latency. The notify digest and read token both
            // target the previous round; the store write + outgoing signal target `roundId`.
            //
            // Poll notifications FIRST — before any send side effect. This lets `beginRound` emit
            // `notified` (FR-004, still before retrieval) and lets a transport reject the round up front
            // (e.g. an out-of-range round id) so an invalid round fails atomically without a
            // half-applied send. One PING digest fetch per round.
            val digest = t.fetchDigest(roundId - 1, NotifyDigest.labelTag(clientLabel))
            // Then the same split a provider front uses (offline-delegation.md §3.1): build the round's
            // operations, execute them against our own transport, apply the receipt.
            val ops = beginRound(roundId, digest)
            val accepted = t.submit(ops.writeToken, ops.frame)
            // Exactly ONE notify signal per round (FR-012 at the notify layer): the peer's, if a real
            // frame was accepted for it, else the decoy to this client's void label.
            val sig = if accepted then ops.signal else ops.fallbackSignal
            t.signal(roundId, sig.label, sig.bit)
            val retrieved = t.retrieve(ops.readToken)
            // Report the round as a carrier unless a real frame was ACTUALLY submitted — a failed or
            // absent send is then indistinguishable from any other carrier round (a fail+retry does
            // not produce two "real-payload" rounds).
            !applyReceiptNow(RoundReceipt(roundId, ranLive = true, accepted, retrieved))
        Right(RoundDecision(plan.roundId, carrier = carrier, plan.retrieve))
      case Left(reason) => Left(EngineError("tick_failed", reason))

  // ---- The round, split (offline-delegation.md §3.1) ---------------------------------------------

  /** What `beginRound` left for `applyReceipt`: the effects that hold only if THIS round's write was
    * really accepted, and whose frame the read was for. */
  private final class PendingRound(
      val roundId: Long,
      val realWrite: Boolean,
      val onAccepted: () => Unit,
      val readFor: Option[String]
  )
  private var pendingRound: Option[PendingRound] = None

  private def confirmedSendable(pid: String): Option[(BuddyRuntime, BuddyRelationship)] =
    for
      rt <- runtime.get(pid)
      rel <- book.get(pid) if rel.state == BuddyState.Confirmed && rt.ratchet.canSend
    yield (rt, rel)

  /** This client's decoy signal for `roundId`: to its own void label, which nobody fetches. */
  private def decoySignal(roundId: Long): RoundSignal =
    val void = voidNotifyLabel
    RoundSignal(NotifyDigest.labelTag(void), NotifyDigest.bit(void, roundId))

  /** The signal that tells `rel`'s peer it has mail in `roundId` — or the decoy when we don't know
    * the peer's notify label. Labels are tagged to a FIXED width (NotifyDigest.labelTag) so real and
    * decoy signals are byte-length identical; otherwise the sealed size would leak active-vs-idle. */
  private def peerSignal(rel: BuddyRelationship, roundId: Long): RoundSignal =
    if rel.peerNotifyLabel.nonEmpty then
      RoundSignal(
        NotifyDigest.labelTag(rel.peerNotifyLabel),
        NotifyDigest.bit(rel.addrKey, roundId)
      )
    else decoySignal(roundId)

  /** Make sure `pid`'s in-flight head is retained and current: open a new head (picking the lane) if
    * none is in flight, and (re)encrypt it only when it is new or our ack advanced. Shared by
    * [[beginRound]] and [[buildBundle]], so a bundle opens a head EXACTLY as a live round would
    * (offline-delegation.md §3.4). Returns whether a head is retained afterwards — `ctrlHeadBytes`
    * can abort the attempt and drop the head instead of producing bytes. */
  private def ensureHead(pid: String, rt: BuddyRuntime): Boolean =
    if rt.headSeq == ArqFrame.NoSeq then
      // A new head opens: pick the lane. `ChunkScheduler` (Phase 2's pure policy) spends an idle
      // round on a chunk first — replacing the cover write at zero marginal frames (a-i) — and on a
      // busy round cedes at most 1 in `busyStride` to chunks so content is never starved (a-ii / the
      // doc's head-of-line caveat). It is consulted once per HEAD rather than once per round because
      // stop-and-wait pins one message across many rounds, so a per-round vote would not describe
      // the lane share.
      val contentPending = outbox.get(pid).exists(_.nonEmpty)
      val (decision, next) = ChunkScheduler.decide(
        rt.sched,
        chunkPending = rt.ctrl.nonEmpty,
        contentPending = contentPending,
        policy = ChunkScheduler.Policy.Default
      )
      rt.sched = next
      rt.headIsCtrl = decision == ChunkScheduler.Decision.Chunk
      if rt.headIsCtrl then
        rt.ctrlHeads += 1
        // The decisive one: the chunk lane won a head that content was waiting for.
        if contentPending then rt.ctrlHeadsOverContent += 1
      rt.headSeq = rt.nextSendSeq
      rt.nextSendSeq += 1
      rt.clearHead()
      if !rt.headIsCtrl then rt.stepsSinceFold += 1 // a content step toward the cadence
    // (Re)encrypt the head only when it's new or our ack advanced; otherwise RE-SEAL the retained one
    // (fresh nonce, same chain position) so the ratchet does not advance per retransmit and no two
    // retransmits are byte-identical (offline-delegation.md §4.1). A CONTROL head is encrypted
    // EXACTLY ONCE and never re-encrypted: an EPOCH_COMMIT's anchor is only valid at the ratchet
    // position it was built at, so re-encrypting one later (at a moved root) would hand the peer a
    // stale anchor — the refresh is a latency nicety, the anchor is correctness. Re-sealing keeps
    // that position, so it is safe.
    val payload: Option[Array[Byte]] =
      if rt.headWire != null && (rt.headIsCtrl || rt.headWireAck == rt.highRecv) then
        None // the retained head stands
      else if rt.headIsCtrl then ctrlHeadBytes(rt)
      else outbox.get(pid).flatMap(_.headOption)
    payload.foreach { p =>
      rt.clearHead() // the superseded head's keys go before the new ones are taken
      rt.headWire = rt.ratchet.encryptRetained(ArqFrame.encode(rt.highRecv, rt.headSeq, p))._2
      rt.headWireAck = rt.highRecv
    }
    rt.headWire != null

  /** Make sure the cached ACK-ONLY frame carries the current `highRecv`. One frame per `highRecv`
    * value, RE-SEALED for every re-ack (offline-delegation.md §4.5 rule 1): re-acking a peer's
    * duplicates — however many arrive while it is away — costs no chain step, so the pair stays
    * inside MaxSkip. A new frame (one step) only when there is a newer ack to carry. Shared by
    * [[beginRound]] and [[buildBundle]], so a bundle never builds an ack-only frame the live path
    * would not also send (§3.4). */
  private def ensureAck(rt: BuddyRuntime): Unit =
    if rt.ackWire == null || rt.ackWireAck != rt.highRecv then
      rt.clearAck()
      rt.ackWire =
        rt.ratchet.encryptRetained(ArqFrame.encode(rt.highRecv, ArqFrame.NoSeq, emptyPayload))._2
      rt.ackWireAck = rt.highRecv

  /** A cover write: a fresh cover token and a fresh random 256-byte frame, with the decoy signal. */
  private def coverWrite(roundId: Long): (Array[Byte], Array[Byte], RoundSignal) =
    coverCounter += 1
    (RetrievalToken.derive(coverKey, "cover", "", coverCounter), coverFrame(), decoySignal(roundId))

  /** A fresh cover-read token (one read per round, never a buddy's frozen read token). */
  private def coverRead(): Array[Byte] =
    coverReadCounter += 1
    RetrievalToken.derive(coverKey, "cover-read", "", coverReadCounter)

  /** Build this device's operations for `roundId`, given the notify `digest` for `roundId - 1`
    * (offline-delegation.md §3.1, phase A → B). Makes every decision a live round makes — rekey
    * bookkeeping, which head or ack goes out, which buddy to read — and emits `notified` (FR-004,
    * before any retrieval). Effects that hold only if the write is really accepted wait for
    * [[applyReceipt]]. Anything opened here (a head, a cached ack) stays valid if the round never
    * runs: it simply goes out next round. A previous round whose receipt never came is dropped. */
  def beginRound(roundId: Long, digest: Array[Byte]): RoundOps =
    val readRound = roundId - 1
    expireIntroductions(roundId)
    // Continuous-PQ rekey (design §7 Phase 3), BEFORE the write decision so a rekey a round is about
    // to spend on a cover write can claim it (option (a-i), zero marginal frames). Only an INITIATOR
    // triggers, so a pair never races two attempts; a fold already armed (committer, pre-anchor) is
    // not disturbed. The timeout clock ticks here, once per round this device runs (§4.4).
    runtime.foreach { (pid, rt) =>
      maybeTimeoutRekey(rt, roundId)
      if rt.role == BuddyRole.Initiator && rt.rekey.isEmpty &&
        !rt.ratchet.epochFoldArmed && confirmedSendable(pid).isDefined
      then maybeStartRekey(pid, rt, roundId)
    }
    // Exactly ONE store write per round (cover traffic, FR-012), under a ROUND-DERIVED token so a
    // reject/retry never recurs (retry-safe addressing, GAP #2). Priority for the one write:
    //   1. (RE)TRANSMIT a queued head to a confirmed buddy that can send — the head is HELD and
    //      re-sealed each round under a fresh round token until the peer ACKs it (no ratchet step,
    //      so an offline peer stays within MaxSkip). Senders are rotated (sendCursor) so no slow
    //      peer's head monopolizes the slot.
    //   2. else an ACK-ONLY frame to a confirmed buddy we owe an ack (so it stops retransmitting),
    //      when we have no real frame for it (a real frame already carries our ack).
    //   3. else a COVER write under a fresh cover token.
    // The store sees one same-shaped 256-byte write per round either way (active/idle uniform).
    val sendable = runtime.keysIterator
      .filter(pid => outbox.get(pid).exists(_.nonEmpty) || runtime(pid).ctrl.nonEmpty)
      .flatMap(pid => confirmedSendable(pid).map((rt, rel) => (pid, rt, rel)))
      .toVector
      .sortBy(_._1)
    val txTarget =
      if sendable.isEmpty then None
      else
        val tgt = sendable((Math.floorMod(sendCursor, sendable.size.toLong)).toInt)
        sendCursor += 1
        Some(tgt)
    // Pairs with nothing queued: a real frame to them (content OR rekey control) already carries
    // the ack. Excluding control-pending pairs also keeps a committer's EPOCH_COMMIT the ONLY frame
    // it has in flight, which is what pins its root at the anchor until the peer has the commit (the
    // gated-liveness argument above).
    def idle(pid: String) =
      !outbox.get(pid).exists(_.nonEmpty) && !runtime.get(pid).exists(_.ctrl.nonEmpty)
    // A real ack owed comes first. Otherwise an UNOPENED pair's opening frame, rotated so one pair
    // whose responder stays offline can't hold the slot (and never delays a real ack).
    val ackTarget = runtime.keysIterator
      .filter(idle)
      .flatMap(pid =>
        confirmedSendable(pid).collect { case (rt, rel) if rt.ackOwed => (pid, rt, rel) }
      )
      .nextOption()
      .orElse {
        val opening = runtime.keysIterator
          .filter(idle)
          .flatMap(pid =>
            confirmedSendable(pid).collect { case (rt, rel) if rt.unopened => (pid, rt, rel) }
          )
          .toVector
          .sortBy(_._1)
        Option.when(opening.nonEmpty) {
          val t = opening(Math.floorMod(openCursor, opening.size.toLong).toInt)
          openCursor += 1
          t
        }
      }
    // `carried` = does THIS wire actually carry our CURRENT `highRecv`? A freshly built frame always
    // does. A retransmit of a retained head only does while `headWireAck` still equals `highRecv` —
    // and a CONTROL head is never re-encrypted (its EPOCH_COMMIT anchor is only valid at the
    // position it was built at), so it keeps its build-time ack even after we receive more. Clearing
    // `ackOwed` there would claim an ack we did not send; nothing compensates, since `ackTarget`
    // skips control-pending pairs. It self-corrects (the peer re-arms `ackOwed` by retransmitting),
    // so this is latency, not deadlock — but the bookkeeping must still be true.
    val decoy = decoySignal(roundId)
    var realWrite = false
    var onAccepted: () => Unit = () => ()
    val (writeToken, frame, signal) = txTarget match
      case Some((pid, rt, rel)) if ensureHead(pid, rt) =>
        val carried = rt.headWireAck == rt.highRecv
        realWrite = true
        // A content/control frame that carries our current ack makes the cached ack-only frame
        // redundant: wipe it (§4.1 wipe table).
        onAccepted = () => if carried then { rt.ackOwed = false; rt.clearAck() }
        val token = dirToken(rel.addrKey, rt.role, peerRole(rt.role), roundId)
        (token, DoubleRatchet.reseal(rt.headWire), peerSignal(rel, roundId))
      case Some(_) =>
        coverWrite(roundId) // `ctrlHeadBytes` aborted the attempt and dropped the head
      case None =>
        ackTarget match
          case Some((_, rt, rel)) =>
            ensureAck(rt)
            realWrite = true
            onAccepted = () =>
              rt.ackOwed = false // an ack-only frame always carries the current ack
            val token = dirToken(rel.addrKey, rt.role, peerRole(rt.role), roundId)
            (token, DoubleRatchet.reseal(rt.ackWire), peerSignal(rel, roundId))
          case None => coverWrite(roundId)
    // Exactly ONE retrieve per round (the schedule's one-retrieve invariant, FR-012 fetch path),
    // NOTIFY-GUIDED per-buddy (FR-004). T041c (collision-free notify): each buddy's notify bit is
    // ROTATED per round (NotifyDigest.bit(addrKey, roundId)), so a collision between two of this
    // receiver's buddies is transient, not permanent. We serve a buddy ONLY when its set bit is
    // UNAMBIGUOUS this round — no OTHER active relationship of this client maps to that bit — which
    // makes the read a GUARANTEED hit (only the holder of the pair key could have sealed that bit),
    // so the read-token stream is non-recurrent (FR-014) UNCONDITIONALLY over collisions. On an
    // ambiguous round we cannot tell which party signaled, so we serve none and issue a fresh cover
    // read; the colliding buddies re-signal next round, where rotation almost surely separates them
    // (a bounded ~1-round delivery delay under collision, never a token recurrence / leak).
    val confirmed = runtime.toSeq.flatMap { case (pid, rt) =>
      book
        .get(pid)
        .filter(_.state == BuddyState.Confirmed)
        .map(rel => (pid, rt, rel, NotifyDigest.bit(rel.addrKey, readRound)))
    }
    // How many of THIS client's ACTIVE relationships (Pending ∪ Confirmed — bounded by `MaxPairs`)
    // map to each bit this round. Pending is included because a peer that confirmed first signals
    // during our confirm window. A confirmed candidate is safe to serve only if its bit is unique
    // across this set (else the set bit might be another party's, so serving the confirmed buddy
    // would miss and recur its token). Removed relationships are EXCLUDED so the set stays bounded —
    // they are retained forever for duplicate-add detection, and a peer that keeps signaling long
    // AFTER we removed it is the same counter-frozen-on-miss residual as the rejected-submit gap,
    // resolved by the same retry-safe addressing (see RecurrenceGapsSpec #2).
    val bitCount: Map[Int, Int] =
      book.relationships.iterator
        .filter(_.state != BuddyState.Removed)
        .foldLeft(Map.empty[Int, Int]) { (m, rel) =>
          val b = NotifyDigest.bit(rel.addrKey, readRound);
          m.updated(b, m.getOrElse(b, 0) + 1)
        }
    val candidates = confirmed.filter { case (_, _, _, b) => NotifyDigest.isSet(digest, b) }
    // Mail is waiting iff some buddy's bit is set (FR-004), even on an ambiguous round.
    if candidates.nonEmpty then emit(EngineEvent.Notified(roundId))
    val signaled =
      candidates.filter { case (_, _, _, b) => bitCount.getOrElse(b, 0) == 1 }.sortBy(_._1)
    val (readToken, readFor) =
      if signaled.nonEmpty then
        // Serve one UNAMBIGUOUSLY-signaled buddy per round, ROTATING the start so co-signaling
        // buddies are not starved (the rest re-signal next round).
        val (pid, rt, rel, _) = signaled((Math.floorMod(recvCursor, signaled.size.toLong)).toInt)
        recvCursor += 1
        // This buddy's ROUND-DERIVED token (retry-safe addressing): a false notify or a collision
        // serves a token used at most once this round, so a miss can never recur it.
        (dirToken(rel.addrKey, peerRole(rt.role), rt.role, readRound), Some(pid))
      else
        // No unambiguously-signaled buddy (idle OR an ambiguous collision round): a cover read.
        (coverRead(), None)
    pendingRound = Some(PendingRound(roundId, realWrite, onAccepted, readFor))
    RoundOps(roundId, writeToken, frame, signal, decoy, readToken)

  /** Apply what ran for the round [[beginRound]] built (offline-delegation.md §3.1). Returns whether a
    * REAL frame (head or ack-only, not a cover) was accepted for this round. If a bundle slot ran
    * instead (`ranLive = false`), nothing from the live set is applied: the head it opened is still
    * retained and simply goes out next round, and no token it held is ever used again. Fails for a
    * receipt that does not match the round `beginRound` last built. */
  def applyReceipt(receipt: RoundReceipt): Either[EngineError, Boolean] =
    if !pendingRound.exists(_.roundId == receipt.roundId) then
      Left(EngineError("receipt_mismatch", "no live round pending for this receipt"))
    else Right(applyReceiptNow(receipt))

  private def applyReceiptNow(receipt: RoundReceipt): Boolean =
    val p = pendingRound.get
    pendingRound = None
    if !receipt.ranLive then false
    else
      if receipt.writeAccepted then p.onAccepted()
      for
        wire <- receipt.retrieved
        pid <- p.readFor
        rt <- runtime.get(pid)
      do receiveFrame(pid, rt, wire, receipt.roundId)
      receipt.writeAccepted && p.realWrite

  /** A standing bundle of `horizon` slots for rounds `[fromRound, fromRound + horizon)`
    * (offline-delegation.md §3.3, §3.4). Opens at most one head per buddy with queued work and builds
    * at most one ack-only frame per `(buddy, highRecv)`, through the SAME code a live round uses, so it
    * never steps the ratchet beyond what the next live round would; every slot then RE-SEALS one of
    * those frames (rotated across buddies) or is a cover write. Every slot's read is a cover read:
    * nothing guides a read while the device is away. Cover counters advance past every value in the
    * bundle, used or not, so no cover token can recur after return (FR-014). Starts no rekey and does
    * not move `sendCursor` or the rekey clock. Every slot has the same shape however much is queued. */
  def buildBundle(fromRound: Long, horizon: Int): Either[EngineError, DelegationBundle] =
    if horizon <= 0 then Left(EngineError("bundle_failed", "horizon must be positive"))
    else
      val items = runtime.keysIterator.toVector.sorted.flatMap { pid =>
        confirmedSendable(pid).flatMap { (rt, rel) =>
          val hasWork = outbox.get(pid).exists(_.nonEmpty) || rt.ctrl.nonEmpty
          if hasWork then Option.when(ensureHead(pid, rt))((rt, rel, rt.headWire))
          else if rt.ackOwed || rt.unopened then
            ensureAck(rt)
            Some((rt, rel, rt.ackWire))
          else None
        }
      }
      val slots = (0 until horizon).toVector.map { i =>
        val r = fromRound + i
        val read = coverRead()
        val decoy = decoySignal(r)
        if items.isEmpty then
          val (token, frame, sig) = coverWrite(r)
          RoundOps(r, token, frame, sig, decoy, read)
        else
          val (rt, rel, retained) = items(i % items.size)
          val token = dirToken(rel.addrKey, rt.role, peerRole(rt.role), r)
          RoundOps(r, token, DoubleRatchet.reseal(retained), peerSignal(rel, r), decoy, read)
      }
      Right(DelegationBundle(fromRound, slots))

  /** Process a frame read for `pid` in `roundId`: run it through the DH double ratchet, then the ARQ
    * (consume the peer's ack, de-duplicate, deliver). */
  private def receiveFrame(pid: String, rt: BuddyRuntime, wire: Array[Byte], roundId: Long): Unit =
    // Run the frame through the DH double ratchet: it trial-decrypts the encrypted header,
    // performs a DH step + skipped-key handling as needed (PCS), and returns the inner
    // block — or None for a carrier / a CACHED content retransmit we already consumed.
    rt.ratchet.decryptDetailed(wire) match
      case DoubleRatchet.DecryptResult.Consumed(position) =>
        // A re-sealed / re-presented DUPLICATE of a frame we already consumed
        // (offline-delegation.md §4.5). Only this pair's writer can produce a frame at
        // this token (covers use cover-derived tokens; a cross-pair frame is under
        // another addrKey's token), so it is the peer retransmitting because it has not
        // seen our ack: owe one — UNLESS the duplicate is of an ack-only frame we have
        // already consumed (rule 2), which never needs an ack and would otherwise make
        // two peers bounce re-sealed acks forever. Paying the ack is a RE-SEAL of the
        // cached ack-only frame (rule 1), so no number of duplicates steps our ratchet.
        // Gate on `highRecv != NoSeq` as before: owe an ack only once we have delivered
        // content from this buddy.
        if rt.highRecv != ArqFrame.NoSeq && !rt.ackOnlySeen.contains(position) then
          rt.ackOwed = true
      case DoubleRatchet.DecryptResult.Undecryptable =>
        // A frame at this pair's token whose header matches no live header key — e.g. a
        // duplicate from a chain whose header key has been retired. Treated as before:
        // owe a (re-)ack once content has been delivered. By rule 1 that costs a re-seal,
        // not a step.
        if rt.highRecv != ArqFrame.NoSeq then rt.ackOwed = true
      case DoubleRatchet.DecryptResult.Delivered(inner, position) =>
        // The responder answers the initiator's FIRST frame once, so the initiator learns the
        // pair is open and stops its opening frames (BuddyRuntime.unopened). Only the first: later
        // ack-only frames still never owe an ack, so acks don't ping-pong.
        if rt.role == BuddyRole.Responder && rt.lastFrameRound == Long.MinValue then
          rt.ackOwed = true
        rt.lastFrameRound = roundId // the peer is demonstrably live (§4.4 clock)
        // ARQ inner block: [ackSeq][msgSeq][padded message].
        // 1) Consume the PEER's ack: it reports the peer's highest received sequence FROM
        //    US, so once it covers our in-flight head, that head is delivered+acked — drop
        //    it + clear its cached wire (advance-on-ack; stops our retransmits).
        val ackSeq = ArqFrame.ackSeqOf(inner)
        if ackSeq > rt.peerAcked then rt.peerAcked = ackSeq
        if rt.headSeq != ArqFrame.NoSeq && rt.peerAcked >= rt.headSeq then
          // Drain the head from whichever lane produced it (content or rekey control).
          if rt.headIsCtrl then rt.ctrl = rt.ctrl.drop(1)
          else outbox.get(pid).filter(_.nonEmpty).foreach(q => dropHead(pid, q))
          rt.headSeq = ArqFrame.NoSeq
          rt.clearHead()
          rt.headIsCtrl = false
        // 2) De-duplicate + deliver by sequence (a retransmit re-presents an already-seen
        //    msgSeq; an ack-only frame carries NoSeq). Owe an ack ONLY for a content frame
        //    (msgSeq != NoSeq) — never for an ack-only, so acks don't ping-pong.
        val msgSeq = ArqFrame.msgSeqOf(inner)
        // Remember where a consumed ACK-ONLY frame sat, so its re-sealed duplicates
        // are recognised and never make us owe an ack (§4.5 rule 2).
        if msgSeq == ArqFrame.NoSeq then rt.noteAckOnly(position)
        if msgSeq != ArqFrame.NoSeq then
          rt.ackOwed = true // received content ⇒ owe the peer an ack
          if ArqFrame.isNewMessage(msgSeq, rt.highRecv) then
            val body = ArqFrame.payloadOf(inner)
            // Byte 0 discriminates a rekey CONTROL envelope from `Frame.pad`'ed user
            // content exactly (ChunkStream's object doc): padded content's byte 0 is
            // the high byte of a length < 256, hence always 0; every control tag is
            // nonzero. Neither can be mistaken for the other.
            if ChunkStream.isControl(body) then
              // Consume the sequence even when the envelope is refused: the frame IS
              // authenticated (it decrypted under this pair's ratchet), so only the
              // peer itself can produce a bad one, and leaving the sequence unconsumed
              // would wedge its stop-and-wait retransmit forever. The rekey itself
              // fails closed inside `onControl`.
              rt.highRecv = msgSeq
              rt.clearAck() // the cached ack-only frame carries an older ack now
              onControl(rt, body, roundId)
            else
              Frame
                .unpad(body, MsgPayloadInner)
                .toOption
                .foreach { p =>
                  rt.highRecv = msgSeq // advance only on successful delivery
                  rt.clearAck() // the cached ack-only frame is now stale
                  rt.stepsSinceFold += 1 // a content step toward the rekey cadence
                  // Content kind (multi-device.md §4.4). A sent-copy is honoured only on a
                  // self pair; anything else (a contact's forged sent-copy, an unknown kind)
                  // is dropped. The sequence is consumed either way, so a bad frame from the
                  // peer can't wedge its stop-and-wait.
                  Engine.decodeContent(p) match
                    case Some(Engine.Content.Text(t)) =>
                      emit(EngineEvent.MessageReceived(pid, t, roundId))
                    case Some(Engine.Content.SentCopy(to, t))
                        if contactOf.get(pid).contains(Engine.Contact.Self) =>
                      emit(EngineEvent.SentCopyReceived(pid, to, t, roundId))
                    case Some(i: Engine.Content.Intro) => onIntro(pid, i)
                    case Some(Engine.Content.IntroShare(id, pub)) => onIntroShare(pid, id, pub)
                    case Some(Engine.Content.IntroPeer(id, pub)) => onIntroPeer(pid, id, pub)
                    case Some(Engine.Content.IntroCancel(id)) => onIntroCancel(pid, id)
                    case _ => ()
                }

  // ---- Introductions (multi-device.md §4.3) ------------------------------------------------------

  /** An `INTRO` on pair `via`: authority first, then dedup and races, then answer with our share. */
  private def onIntro(via: String, i: Engine.Content.Intro): Unit =
    val contact: Option[Engine.Contact] = contactOf.get(via) match
      // On a self pair a sibling may name any contact, or self.
      case Some(Engine.Contact.Self) =>
        if i.contact == Engine.SelfContact then Some(Engine.Contact.Self)
        else Option.when(i.contact.nonEmpty)(Engine.Contact.Named(i.contact))
      // On a contact's pair the new device is that contact's; naming any contact is refused.
      case Some(c @ Engine.Contact.Named(_)) => Option.when(i.contact.isEmpty)(c)
      case None => None
    val introducer = book.get(via).map(r => Engine.hex(r.peerNotifyLabel)).getOrElse("")
    val idHex = Engine.hex(i.id)
    contact match
      case None => emit(EngineEvent.IntroductionRejected(via))
      case Some(_) if pairedLabels.exists(java.util.Arrays.equals(_, i.peerLabel)) => () // paired
      case Some(c) =>
        // Races: keep ONE pending introduction per peer device, from the introducer with the
        // smaller label. The peer applies the same rule to the same introducers, so both ends keep
        // the same one.
        val rival = introsIn.find((_, p) => java.util.Arrays.equals(p.peerLabel, i.peerLabel))
        val keep = rival.forall((_, p) => introducer < p.introducer)
        if keep then
          rival.foreach { (rid, p) => wipe(p.priv); introsIn.remove(rid) }
          val (priv, pub) = x25519.X25519.generateKeyPair()
          introsIn(idHex) = InIntro(via, i.role, i.peerLabel.clone(), c, introducer, priv)
          Engine.introSharePayload(i.id, pub).foreach(enqueuePadded(via, _))

  /** A participant's share, on the pair we asked it on. Once both are in, relay each to the other. */
  private def onIntroShare(via: String, id: Array[Byte], pub: Array[Byte]): Unit =
    val idHex = Engine.hex(id)
    introsOut.get(idHex).foreach { o =>
      if via == o.toX then o.shareX = pub.clone()
      else if via == o.toY then o.shareY = pub.clone()
      if o.shareX != null && o.shareY != null then
        for
          toX <- Engine.introPeerPayload(id, o.shareY)
          toY <- Engine.introPeerPayload(id, o.shareX)
        do
          enqueuePadded(o.toX, toX)
          enqueuePadded(o.toY, toY)
        introsOut.remove(idHex)
    }

  /** The other participant's share, relayed on the pair the introduction came on: derive the pair's
    * secret, wipe the private key, pair and confirm, wipe the secret. */
  private def onIntroPeer(via: String, id: Array[Byte], pub: Array[Byte]): Unit =
    val idHex = Engine.hex(id)
    introsIn.get(idHex).filter(_.via == via).foreach { i =>
      introsIn.remove(idHex)
      val secret =
        try Some(x25519.X25519.sharedSecret(i.priv, pub))
        catch case _: Exception => None // a non-canonical or low-order share: drop it
      wipe(i.priv)
      secret.foreach { s =>
        val paired = for
          r <- addBuddy(s, i.role, peerNotifyLabel = i.peerLabel)
          _ <- confirmBuddy(r.pairId, matched = true)
          _ <- i.contact match
            case Engine.Contact.Self => assignSelf(r.pairId)
            case Engine.Contact.Named(n) => assignContact(r.pairId, n)
        yield r.pairId
        wipe(s)
        paired match
          case Right(newPid) =>
            val name = i.contact match
              case Engine.Contact.Self => Engine.SelfContact
              case Engine.Contact.Named(n) => n
            emit(EngineEvent.DeviceIntroduced(newPid, name))
          case Left(_) => emit(EngineEvent.IntroductionRejected(via))
      }
    }

  /** The introducer gave up: only the device that sent `INTRO(id)` may cancel it. */
  private def onIntroCancel(via: String, id: Array[Byte]): Unit =
    val idHex = Engine.hex(id)
    introsIn.get(idHex).filter(_.via == via).foreach { i =>
      wipe(i.priv); introsIn.remove(idHex)
    }

  /** An introduction still missing a share after H rounds is cancelled (§4.3 Erasure). */
  private def expireIntroductions(roundId: Long): Unit =
    lastRound = roundId
    introsOut.foreach { (_, o) => if o.started == Long.MinValue then o.started = roundId }
    val stale = introsOut.collect {
      case (idHex, o) if roundId - o.started > Delegation.HorizonRounds => (idHex, o)
    }
    stale.foreach { (idHex, o) =>
      val id = Engine.unhex(idHex)
      Engine.introCancelPayload(id).foreach { c =>
        if o.shareX != null then enqueuePadded(o.toX, c)
        if o.shareY != null then enqueuePadded(o.toY, c)
      }
      introsOut.remove(idHex)
    }

  private def dropHead(pid: String, q: Vector[Array[Byte]]): Unit =
    val rest = q.drop(1)
    if rest.isEmpty then outbox.remove(pid) else outbox(pid) = rest

  /** Active (non-removed) buddy count — presentation helper; carries no key material. */
  def buddyCount: Int = book.size
  def confirmedCount: Int = book.confirmedCount

/** Contacts and the content encoding (design/multi-device.md §4.2, §4.4). */
object Engine:
  /** The name `contacts` reports the user's own other devices under. */
  val SelfContact: String = "self"

  /** What a pair is: one of a named person's devices, or one of the user's own (self). */
  enum Contact:
    case Self
    case Named(name: String)

  /** A content message, after the ratchet and ARQ layers. */
  enum Content:
    case Text(plaintext: String)
    case SentCopy(contact: String, plaintext: String)

    /** Introduction (multi-device.md §4.3): pair with the device labelled `peerLabel`, in `role`.
      * `contact` is honoured only on a self pair; on a contact's pair it must be empty. */
    case Intro(id: Array[Byte], role: BuddyRole, peerLabel: Array[Byte], contact: String)

    /** A participant's ephemeral X25519 public key, to the introducer. */
    case IntroShare(id: Array[Byte], pub: Array[Byte])

    /** The other participant's public key, relayed by the introducer. */
    case IntroPeer(id: Array[Byte], pub: Array[Byte])

    /** The introducer gives up on introduction `id`; discard its private key. */
    case IntroCancel(id: Array[Byte])

  /** Bytes of an introduction id. Random; names one introduction across its messages. */
  val IntroIdBytes: Int = 8

  private[engine] def hex(b: Array[Byte]): String = b.map(x => f"${x & 0xff}%02x").mkString
  private[engine] def unhex(s: String): Array[Byte] =
    s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  /** Content payloads open with ONE kind byte, inside the `Frame.pad` length prefix (so byte 0 of
    * the padded region stays the length's high byte, 0, and never looks like a control tag). */
  private val KindText: Byte = 0
  private val KindSentCopy: Byte = 1
  private val KindIntro: Byte = 2
  private val KindIntroShare: Byte = 3
  private val KindIntroPeer: Byte = 4
  private val KindIntroCancel: Byte = 5
  private val KeyBytes = 32 // an X25519 public key

  private def padded(payload: Array[Byte]): Either[EngineError, Array[Byte]] =
    Frame
      .pad(payload, ArqFrame.PayloadBytes)
      // Fixed message: the length is derivable from the plaintext, so do not report it.
      .left
      .map(_ => EngineError("message_too_long", "message exceeds the frame payload limit"))

  /** `[KindText][utf-8 text]`, padded. */
  def textPayload(plaintext: String): Either[EngineError, Array[Byte]] =
    padded(KindText +: plaintext.getBytes(UTF_8))

  /** `[KindSentCopy][contact length (1)][contact utf-8][text utf-8]`, padded. */
  def sentCopyPayload(contact: String, plaintext: String): Either[EngineError, Array[Byte]] =
    val c = contact.getBytes(UTF_8)
    if c.length > 255 then Left(EngineError("invalid_arg", "contact name too long"))
    else padded(Array(KindSentCopy, c.length.toByte) ++ c ++ plaintext.getBytes(UTF_8))

  /** `[KindIntro][id 8][role 1][label length 1][label][contact length 1][contact utf-8]`. */
  def introPayload(
      id: Array[Byte],
      role: BuddyRole,
      peerLabel: Array[Byte],
      contact: String
  ): Either[EngineError, Array[Byte]] =
    val c = contact.getBytes(UTF_8)
    if peerLabel.length > 255 || c.length > 255 then
      Left(EngineError("invalid_arg", "label or contact name too long"))
    else
      val r: Byte = if role == BuddyRole.Initiator then 1 else 2
      padded(
        Array(KindIntro) ++ id ++ Array(r, peerLabel.length.toByte) ++ peerLabel ++
          Array(c.length.toByte) ++ c
      )

  def introSharePayload(id: Array[Byte], pub: Array[Byte]): Either[EngineError, Array[Byte]] =
    padded(KindIntroShare +: (id ++ pub))
  def introPeerPayload(id: Array[Byte], pub: Array[Byte]): Either[EngineError, Array[Byte]] =
    padded(KindIntroPeer +: (id ++ pub))
  def introCancelPayload(id: Array[Byte]): Either[EngineError, Array[Byte]] =
    padded(KindIntroCancel +: id)

  private def decodeIntro(p: Array[Byte]): Option[Content] =
    val I = IntroIdBytes
    if p.length < 1 + I + 2 then None
    else
      val role = p(1 + I) match
        case 1 => Some(BuddyRole.Initiator)
        case 2 => Some(BuddyRole.Responder)
        case _ => None
      val ln = p(2 + I) & 0xff
      val cAt = 3 + I + ln
      if role.isEmpty || p.length < cAt + 1 then None
      else
        val cn = p(cAt) & 0xff
        if p.length != cAt + 1 + cn then None
        else
          Some(
            Content.Intro(
              p.slice(1, 1 + I),
              role.get,
              p.slice(3 + I, 3 + I + ln),
              new String(p, cAt + 1, cn, UTF_8)
            )
          )

  private def idAndKey(p: Array[Byte]): Option[(Array[Byte], Array[Byte])] =
    Option.when(p.length == 1 + IntroIdBytes + KeyBytes)(
      (p.slice(1, 1 + IntroIdBytes), p.slice(1 + IntroIdBytes, p.length))
    )

  /** The inverse of the encoders above; `None` for anything else (an unknown kind, a truncated or
    * oversized message), which the receiver drops. */
  def decodeContent(p: Array[Byte]): Option[Content] =
    if p.isEmpty then None
    else
      p(0) match
        case KindIntro => decodeIntro(p)
        case KindIntroShare => idAndKey(p).map(Content.IntroShare.apply)
        case KindIntroPeer => idAndKey(p).map(Content.IntroPeer.apply)
        case KindIntroCancel if p.length == 1 + IntroIdBytes =>
          Some(Content.IntroCancel(p.slice(1, 1 + IntroIdBytes)))
        case KindText => Some(Content.Text(new String(p, 1, p.length - 1, UTF_8)))
        case KindSentCopy if p.length >= 2 =>
          val n = p(1) & 0xff
          if p.length < 2 + n then None
          else
            Some(
              Content.SentCopy(
                new String(p, 2, n, UTF_8),
                new String(p, 2 + n, p.length - 2 - n, UTF_8)
              )
            )
        case _ => None
