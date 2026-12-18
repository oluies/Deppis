package engine

import engine.PqTestKit.{FakeBackend, hex}
import org.scalatest.funsuite.AnyFunSuite

import scala.collection.mutable

/** Phase 1 of `design/multi-device.md` (T043, US5): the engine-level tests written BEFORE the
  * contact layer (T045) and the linking/introduction/sync work (T044) they describe.
  *
  * Cross-platform (JVM + Scala.js), in `crosstest/` like the offline-delegation Phase 1 spec.
  *
  * ==The seam: [[MultiDevice]]==
  * The design adds API the engine doesn't have yet: contacts, fan-out sends, sent-copies, device
  * linking, introductions, revocation. The tests call it through the [[MultiDevice]] trait. Today
  * its only implementation, [[NotYet]], throws [[NotYetImplemented]] naming the task that adds each
  * operation. When T045/T044 land, their PRs implement the trait over the real engine API.
  *
  * Everything the engine CAN already do runs for real: devices are full engines, and pairs between
  * devices are made by hand with today's `addBuddy`, exactly as §4.1–§4.2 describe a device and a
  * pair.
  *
  * ==Expected-to-fail tests==
  * Tests that need new behaviour are wrapped in `pendingUntilFixed`: PENDING while they fail, a
  * FAILURE the moment they pass, so the PR that implements them must remove the wrapper. Tests that
  * pin what must hold both today and afterwards (non-coordination, §5) run normally.
  *
  * The server-round versions (over `integration.RoundStack`) follow once this phase is agreed.
  * `DEV, NO METADATA PRIVACY` stands. */
class MultiDeviceCrossSpec extends AnyFunSuite:

  // ---------------------------------------------------------------------------------------------
  // Devices on one in-memory backend, with a per-device record of what each one sends.

  /** Every backend operation one device makes, tagged with the round it made it in. */
  private final class RecordingTransport(inner: RoundTransport) extends RoundTransport:
    var round = 0L
    val writes = mutable.ArrayBuffer.empty[(Long, String, String)] // (round, token, frame)
    val reads = mutable.ArrayBuffer.empty[(Long, String)] // (round, token)
    val signals = mutable.ArrayBuffer.empty[(Long, String)] // (round, receiver label)
    val digests = mutable.ArrayBuffer.empty[(Long, String)] // (round, own label)
    def submit(token: Array[Byte], frame: Array[Byte]): Boolean =
      writes += ((round, hex(token), hex(frame))); inner.submit(token, frame)
    def retrieve(token: Array[Byte]): Option[Array[Byte]] =
      reads += ((round, hex(token))); inner.retrieve(token)
    override def signal(roundId: Long, label: Array[Byte], bit: Int): Unit =
      signals += ((round, hex(label))); inner.signal(roundId, label, bit)
    def fetchDigest(roundId: Long, clientLabel: Array[Byte]): Array[Byte] =
      digests += ((round, hex(clientLabel))); inner.fetchDigest(roundId, clientLabel)

  private final class World:
    val be = FakeBackend()
    private var secrets = 0

    /** pairId of every hand-made pair, by (device, peer) in both orders. */
    val pairIds = mutable.Map.empty[(String, String), String]

    final class Device(val user: String, val name: String):
      val world: World = World.this
      val label: Array[Byte] = s"$user/$name".getBytes("UTF-8")
      val rec = RecordingTransport(be.transport())
      val engine: Engine = Engine(Some(rec), clientLabel = label)

      /** (pairId, plaintext, round) for every message this device received. */
      val inbox = mutable.ArrayBuffer.empty[(String, String, Long)]

      /** (contact, plaintext) for every sent-copy a sibling delivered to this device. */
      val sentCopies = mutable.ArrayBuffer.empty[(String, String)]
      def tick(r: Long): Unit =
        rec.round = r
        engine.tick(r).left.foreach(e => fail(s"$user/$name tick $r: $e"))
        engine.drainEvents().foreach {
          case EngineEvent.MessageReceived(p, t, _) => inbox += ((p, t, r))
          case EngineEvent.SentCopyReceived(_, c, t, _) => sentCopies += ((c, t))
          case _ => ()
        }
      def texts: Seq[String] = inbox.map(_._2).toSeq
      override def toString = s"$user/$name"

    val devices = mutable.ArrayBuffer.empty[Device]
    def device(user: String, name: String): Device =
      val d = Device(user, name); devices += d; d

    /** Pair two devices BY HAND with today's API: the out-of-band pairing §4.3 uses for linking,
      * and the result an introduction must produce. */
    def pair(a: Device, b: Device): String =
      secrets += 1
      val s = s"oob-$secrets-$a-$b".getBytes("UTF-8")
      val pa = a.engine.addBuddy(s, BuddyRole.Initiator, peerNotifyLabel = b.label).toOption.get
      val pb = b.engine.addBuddy(s, BuddyRole.Responder, peerNotifyLabel = a.label).toOption.get
      assert(pa.pairId == pb.pairId)
      a.engine.confirmBuddy(pa.pairId, matched = true).toOption.get
      b.engine.confirmBuddy(pb.pairId, matched = true).toOption.get
      a.engine.drainEvents(); b.engine.drainEvents()
      pairIds((a.toString, b.toString)) = pa.pairId; pairIds((b.toString, a.toString)) = pa.pairId
      pa.pairId

    def run(devices: Seq[Device], from: Long, to: Long): Unit =
      for r <- from to to do devices.foreach(_.tick(r))

  // ---------------------------------------------------------------------------------------------
  // The API the design adds (multi-device.md §4). Implemented by T045 (contacts, fan-out, limits)
  // and T044 (linking, introductions, sync, revocation).

  private trait MultiDevice:
    /** §4.2: file `device`'s pair with `peer` under the contact named `contact` (or "self"). */
    def assign(device: World#Device, peer: World#Device, contact: String): Unit

    /** §4.4: send `text` to every device of `contact`, plus a sent-copy to every sibling. */
    def sendToContact(from: World#Device, contact: String, text: String): Unit

    /** §4.3: link `fresh` to the user's existing device by the out-of-band QR pairing; the standing
      * introduction rule then introduces it to every contact device and every sibling. */
    def link(existing: World#Device, fresh: World#Device): Unit

    /** §4.3: add a contact device by QR after linking; the rule introduces the siblings. */
    def addContactDevice(own: World#Device, contactDevice: World#Device, contact: String): Unit

    /** The peer labels `device` holds a CONFIRMED pair with (what §4.6 syncs). */
    def pairedLabels(device: World#Device): Set[String]

    /** Introduction secrets and ephemeral private keys `device` currently holds (§4.3 Erasure). */
    def introSecretsHeld(device: World#Device): Int

    /** Have `from` send a raw control frame over its pair with `to`: an adversarial peer. */
    def sendIntro(from: World#Device, to: World#Device, peerLabel: String, contact: String): Unit
    def sendRevoke(from: World#Device, to: World#Device, revokedLabel: String): Unit

    /** §4.6: the contact list as `device` sees it (name -> device labels). */
    def contacts(device: World#Device): Map[String, Set[String]]
    def renameContact(device: World#Device, contact: String, newName: String): Unit
    def removeContact(device: World#Device, contact: String): Unit

    /** §4.7: `by` revokes its sibling `revoked`. */
    def revokeDevice(by: World#Device, revoked: World#Device): Unit

  /** An ordinary exception, not `NotImplementedError`: `pendingUntilFixed` reports only exceptions
    * as PENDING, and a fatal-looking `Error` would fail the test instead. */
  private final class NotYetImplemented(what: String) extends RuntimeException(what)

  private object NotYet extends MultiDevice:
    private def t045 = throw NotYetImplemented("contact layer and fan-out: T045")
    private def t044 = throw NotYetImplemented("linking, introductions, sync: T044")
    def assign(device: World#Device, peer: World#Device, contact: String): Unit = t045
    def sendToContact(from: World#Device, contact: String, text: String): Unit = t045
    def link(existing: World#Device, fresh: World#Device): Unit = t044
    def addContactDevice(own: World#Device, contactDevice: World#Device, contact: String): Unit =
      t044
    def pairedLabels(device: World#Device): Set[String] = t044
    def introSecretsHeld(device: World#Device): Int = t044
    def sendIntro(from: World#Device, to: World#Device, peerLabel: String, contact: String): Unit =
      t044
    def sendRevoke(from: World#Device, to: World#Device, revokedLabel: String): Unit = t044
    def contacts(device: World#Device): Map[String, Set[String]] = t044
    def renameContact(device: World#Device, contact: String, newName: String): Unit = t044
    def removeContact(device: World#Device, contact: String): Unit = t044
    def revokeDevice(by: World#Device, revoked: World#Device): Unit = t044

  /** T045 is in: contacts and fan-out run on the engine. T044's operations are still [[NotYet]]. */
  private object Engine045 extends MultiDevice:
    private def pid(d: World#Device, peer: World#Device): String =
      d.world.pairIds((d.toString, peer.toString))
    def assign(device: World#Device, peer: World#Device, contact: String): Unit =
      val r =
        if contact == Engine.SelfContact then device.engine.assignSelf(pid(device, peer))
        else device.engine.assignContact(pid(device, peer), contact)
      r.left.foreach(e => fail(s"assign $device -> $peer: $e"))
    def sendToContact(from: World#Device, contact: String, text: String): Unit =
      from.engine.sendToContact(contact, text).left.foreach(e => fail(s"send from $from: $e"))
    // T044, first slice: introductions exist; the standing rule (link) does not yet.
    def pairedLabels(device: World#Device): Set[String] = device.engine.pairedLabels.map(hex).toSet
    def introSecretsHeld(device: World#Device): Int = device.engine.introSecretsHeld
    def contacts(device: World#Device): Map[String, Set[String]] =
      device.engine.contacts.view
        .mapValues(_.flatMap(device.engine.peerLabelOf).map(hex))
        .toMap

    /** A contact's INTRO naming a contact: `from` files its pair with `to` as self and introduces
      * `to` to the device labelled `peerLabel`, filed under `contact` on `from`'s side. */
    def sendIntro(from: World#Device, to: World#Device, peerLabel: String, contact: String): Unit =
      val w = from.world
      val peer = w.devices.find(d => hex(d.label) == peerLabel).getOrElse(fail("no such device"))
      val toPair = pid(from, to); val peerPair = pid(from, peer)
      from.engine.assignSelf(toPair)
      if contact == Engine.SelfContact then from.engine.assignSelf(peerPair)
      else from.engine.assignContact(peerPair, contact)
      from.engine.introduce(toPair, peerPair).left.foreach(e => fail(s"introduce: $e"))
    export NotYet.{link, addContactDevice, sendRevoke}
    export NotYet.{renameContact, removeContact, revokeDevice}

  private val md: MultiDevice = Engine045

  private def lbl(d: World#Device): String = hex(d.label)

  // ---------------------------------------------------------------------------------------------
  // §5 / FR-011 — runs today and must keep passing.

  test("non-coordination: two devices of one user share no token, frame or label, one op set each"):
    val w = World()
    val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
    val b1 = w.device("bob", "b1")
    w.pair(d1, d2) // self pair
    val p1 = w.pair(b1, d1)
    val p2 = w.pair(b1, d2)
    // Real traffic in every direction, with both of alice's devices live throughout.
    b1.engine.sendMessage(p1, "to d1"); b1.engine.sendMessage(p2, "to d2")
    d1.engine.sendMessage(p1, "from d1"); d2.engine.sendMessage(p2, "from d2")
    w.run(Seq(d1, d2, b1), 1, 120)
    assert(d1.texts.contains("to d1") && d2.texts.contains("to d2"), "traffic actually flowed")
    assert(b1.texts.toSet == Set("from d1", "from d2"))

    for d <- Seq(d1, d2) do
      // Exactly one write, read, signal and digest fetch per round, whatever the device is doing.
      for (name, ops) <- Seq(
          "write" -> d.rec.writes.map(_._1),
          "read" -> d.rec.reads.map(_._1),
          "signal" -> d.rec.signals.map(_._1),
          "digest" -> d.rec.digests.map(_._1)
        )
      do assert(ops.toSeq == (1L to 120L), s"$d: one $name per round")

    // Nothing either device puts on the wire, or reads, ever appears in the other's traffic.
    val (t1, t2) = (d1.rec.writes.map(_._2).toSet, d2.rec.writes.map(_._2).toSet)
    assert(t1.intersect(t2).isEmpty, "no write token in common")
    assert(d1.rec.reads.map(_._2).toSet.intersect(d2.rec.reads.map(_._2).toSet).isEmpty)
    assert(d1.rec.writes.map(_._3).toSet.intersect(d2.rec.writes.map(_._3).toSet).isEmpty)
    // Each fetches only its own digest, under its own label's tag.
    assert(d1.rec.digests.map(_._2).toSet == Set(hex(NotifyDigest.labelTag(d1.label))))
    assert(d2.rec.digests.map(_._2).toSet == Set(hex(NotifyDigest.labelTag(d2.label))))

  // ---------------------------------------------------------------------------------------------
  // §4.4–§4.5 — contacts and fan-out (T045).

  test("two-device delivery: one send reaches both devices, and the sibling gets a sent-copy"):
    locally {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val (b1, b2) = (w.device("bob", "b1"), w.device("bob", "b2"))
      for x <- Seq(d1, d2); y <- Seq(b1, b2) do w.pair(x, y)
      w.pair(d1, d2); w.pair(b1, b2)
      for x <- Seq(d1, d2); y <- Seq(b1, b2) do { md.assign(x, y, "bob"); md.assign(y, x, "alice") }
      md.assign(d1, d2, "self"); md.assign(d2, d1, "self")
      md.assign(b1, b2, "self"); md.assign(b2, b1, "self")

      md.sendToContact(b1, "alice", "hello alice")
      md.sendToContact(d1, "bob", "hello bob")
      w.run(Seq(d1, d2, b1, b2), 1, 120)
      assert(d1.texts.contains("hello alice") && d2.texts.contains("hello alice"))
      assert(b1.texts.contains("hello bob") && b2.texts.contains("hello bob"))
      assert(d2.sentCopies.contains(("bob", "hello bob")), "d2 holds the sent-copy of d1's message")
    }

  test("limits: 512 contacts at the device cap fit (MaxPairs = 2,051, a 4,096-bit digest)"):
    locally {
      assert(buddy.Buddy.MaxBuddies == 512, "the contact limit stays at FR-015's 512")
      assert(NotifyDigest.Bits == 4096, "digest raised so pairs at the device cap fit (§4.2)")
    }

  // ---------------------------------------------------------------------------------------------
  // §4.3 — linking and introductions (T044).

  private def fullMesh(users: Map[String, Seq[World#Device]]): Unit =
    val all = users.values.flatten.toSeq
    for d <- all do
      val expected = all.filterNot(_ eq d).map(lbl).toSet
      assert(md.pairedLabels(d) == expected, s"$d pairs exactly once with every other device")

  test("introductions: a linked device is paired with every contact device, exactly once"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val (b1, b2) = (w.device("bob", "b1"), w.device("bob", "b2"))
      w.pair(d1, b1); w.pair(d1, b2); w.pair(b1, b2)
      md.link(d1, d2)
      w.run(Seq(d1, d2, b1, b2), 1, 400)
      fullMesh(Map("alice" -> Seq(d1, d2), "bob" -> Seq(b1, b2)))
    }

  test("introductions: both sides link a device at once, and still one pair per device pair"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val (b1, b2) = (w.device("bob", "b1"), w.device("bob", "b2"))
      w.pair(d1, b1)
      md.link(d1, d2); md.link(b1, b2) // neither side knows the other's new device yet
      w.run(Seq(d1, d2, b1, b2), 1, 800)
      fullMesh(Map("alice" -> Seq(d1, d2), "bob" -> Seq(b1, b2)))
    }

  test("introductions: a contact added after linking reaches every sibling"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val c1 = w.device("carol", "c1")
      md.link(d1, d2)
      w.run(Seq(d1, d2), 1, 50)
      md.addContactDevice(d1, c1, "carol")
      w.run(Seq(d1, d2, c1), 51, 400)
      fullMesh(Map("alice" -> Seq(d1, d2), "carol" -> Seq(c1)))
    }

  test("introductions: a third linked device completes the self mesh"):
    pendingUntilFixed {
      val w = World()
      val Seq(d1, d2, d3) = Seq("d1", "d2", "d3").map(w.device("alice", _))
      md.link(d1, d2)
      w.run(Seq(d1, d2), 1, 50)
      md.link(d1, d3) // only d1 pairs with d3 directly; d2–d3 must come from an introduction
      w.run(Seq(d1, d2, d3), 51, 400)
      fullMesh(Map("alice" -> Seq(d1, d2, d3)))
    }

  test("introductions: two introducers racing on one pair leave exactly one working pair"):
    pendingUntilFixed {
      val w = World()
      val Seq(d1, d2, d3) = Seq("d1", "d2", "d3").map(w.device("alice", _))
      val b1 = w.device("bob", "b1")
      md.link(d1, d2); md.link(d1, d3)
      w.pair(d1, b1); w.pair(d2, b1) // d1 and d2 can both introduce d3 to b1
      w.run(Seq(d1, d2, d3, b1), 1, 600)
      fullMesh(Map("alice" -> Seq(d1, d2, d3), "bob" -> Seq(b1)))
      md.sendToContact(b1, "alice", "after the race")
      w.run(Seq(d1, d2, d3, b1), 601, 700)
      assert(d3.texts.contains("after the race"), "the surviving d3–b1 pair works")
    }

  test("introductions: the introducer never holds the new pair's secret"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val b1 = w.device("bob", "b1")
      w.pair(d1, b1)
      md.link(d1, d2)
      for r <- 1L to 400L do
        Seq(d1, d2, b1).foreach(_.tick(r))
        assert(md.introSecretsHeld(d1) == 0, s"round $r: the introducer holds no secret")
      assert(md.introSecretsHeld(d2) == 0 && md.introSecretsHeld(b1) == 0, "wiped after pairing")
      fullMesh(Map("alice" -> Seq(d1, d2), "bob" -> Seq(b1)))
    }

  // ---------------------------------------------------------------------------------------------
  // §4.3 / §4.7 — authority (T044). Negative: a contact can't act outside its own contact.

  test("authority: an INTRO claiming self, from a contact's pair, is rejected"):
    locally {
      val w = World()
      val d1 = w.device("alice", "d1")
      val (m1, m2) = (w.device("mallory", "m1"), w.device("mallory", "m2"))
      w.pair(d1, m1); w.pair(m1, m2)
      md.sendIntro(m1, d1, peerLabel = lbl(m2), contact = "self")
      w.run(Seq(d1, m1, m2), 1, 200)
      assert(!md.contacts(d1).getOrElse("self", Set.empty).contains(lbl(m2)), "m2 is not alice's")
    }

  test("authority: a REVOKE for a device outside the sender's contact is rejected"):
    pendingUntilFixed {
      val w = World()
      val d1 = w.device("alice", "d1")
      val (m1, c1) = (w.device("mallory", "m1"), w.device("carol", "c1"))
      w.pair(d1, m1); w.pair(d1, c1)
      md.sendRevoke(m1, d1, revokedLabel = lbl(c1))
      w.run(Seq(d1, m1, c1), 1, 200)
      assert(md.pairedLabels(d1).contains(lbl(c1)), "carol's pair survives mallory's REVOKE")
    }

  test("revocation: any of the user's devices may revoke a sibling, and contacts drop it"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val b1 = w.device("bob", "b1")
      w.pair(d1, b1)
      md.link(d1, d2)
      w.run(Seq(d1, d2, b1), 1, 400)
      md.revokeDevice(d2, d1) // not the first device: any sibling may revoke (decided, Q2)
      w.run(Seq(d2, b1), 401, 700)
      assert(!md.pairedLabels(b1).contains(lbl(d1)), "bob dropped the revoked device")
      assert(!md.pairedLabels(d2).contains(lbl(d1)))
    }

  // ---------------------------------------------------------------------------------------------
  // §4.6 — divergent state (T044).

  test("partition: contact-list changes made apart converge, and the traffic shape holds"):
    pendingUntilFixed {
      val w = World()
      val (d1, d2) = (w.device("alice", "d1"), w.device("alice", "d2"))
      val (b1, c1) = (w.device("bob", "b1"), w.device("carol", "c1"))
      w.pair(d1, b1); w.pair(d1, c1)
      md.link(d1, d2)
      w.run(Seq(d1, d2, b1, c1), 1, 400)
      // Apart: d1 renames bob while d2 removes carol.
      md.renameContact(d1, "bob", "Bobby")
      w.run(Seq(d1, b1, c1), 401, 450)
      md.removeContact(d2, "carol")
      w.run(Seq(d2, b1, c1), 451, 500)
      // Together again.
      w.run(Seq(d1, d2, b1, c1), 501, 800)
      assert(md.contacts(d1) == md.contacts(d2), "converged")
      assert(md.contacts(d1).contains("Bobby") && !md.contacts(d1).contains("carol"))
      for d <- Seq(d1, d2) do
        assert(d.rec.writes.map(_._1).distinct.size == d.rec.writes.size, s"$d: one write a round")
    }
