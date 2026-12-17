package integration.multidevice

import engine.NotifyDigest
import integration.RoundStack
import org.scalatest.funsuite.AnyFunSuite

/** T043 (US5), server-round half: the multi-device scenarios of `design/multi-device.md` §7 over a
  * REAL server round — client engines on the JVM ObliviousStore + NotificationService through
  * `GrpcRoundTransport` and in-process gRPC ([[RoundStack]]), not the in-memory fake. The
  * engine-level half is `protocol-core/crosstest/.../engine/MultiDeviceCrossSpec`.
  *
  * The design's new API (contacts, fan-out, linking, contact-list sync) is reached through the
  * [[MultiDevice]] seam, as in the engine-level spec. Its placeholder throws [[NotYetImplemented]]
  * until T045/T044 implement it over the engine; the tests that need it are `pendingUntilFixed`.
  * Non-coordination (§5) already holds and runs normally. Labeled DEV: dev store and notify key. */
class MultiDeviceRoundSpec extends AnyFunSuite:

  private final class NotYetImplemented(what: String) extends RuntimeException(what)

  private trait MultiDevice:
    def assign(device: RoundStack#Device, peer: RoundStack#Device, contact: String): Unit
    def sendToContact(from: RoundStack#Device, contact: String, text: String): Unit
    def link(existing: RoundStack#Device, fresh: RoundStack#Device): Unit
    def pairedLabels(device: RoundStack#Device): Set[String]
    def contacts(device: RoundStack#Device): Map[String, Set[String]]
    def renameContact(device: RoundStack#Device, contact: String, newName: String): Unit

  private object NotYet extends MultiDevice:
    private def t045 = throw NotYetImplemented("contact layer and fan-out: T045")
    private def t044 = throw NotYetImplemented("linking, introductions, sync: T044")
    def assign(device: RoundStack#Device, peer: RoundStack#Device, contact: String): Unit = t045
    def sendToContact(from: RoundStack#Device, contact: String, text: String): Unit = t045
    def link(existing: RoundStack#Device, fresh: RoundStack#Device): Unit = t044
    def pairedLabels(device: RoundStack#Device): Set[String] = t044
    def contacts(device: RoundStack#Device): Map[String, Set[String]] = t044
    def renameContact(device: RoundStack#Device, contact: String, newName: String): Unit = t044

  /** T045 is in: contacts and fan-out run on the engine. T044's operations are still [[NotYet]]. */
  private object Engine045 extends MultiDevice:
    def assign(device: RoundStack#Device, peer: RoundStack#Device, contact: String): Unit =
      val pid = device.pairIdWith(peer)
      val r =
        if contact == engine.Engine.SelfContact then device.engine.assignSelf(pid)
        else device.engine.assignContact(pid, contact)
      r.left.foreach(e => fail(s"assign ${device.name} -> ${peer.name}: $e"))
    def sendToContact(from: RoundStack#Device, contact: String, text: String): Unit =
      from.engine.sendToContact(contact, text).left.foreach(e => fail(s"send: $e"))
    export NotYet.{link, pairedLabels, contacts, renameContact}

  private val md: MultiDevice = Engine045

  private def tag(d: RoundStack#Device) = RoundStack.hex(NotifyDigest.labelTag(d.label))

  test("non-coordination over a server round: two devices of one user stay unlinkable"):
    val stack = RoundStack()
    try
      val (d1, d2, b1) =
        (stack.device("alice-d1"), stack.device("alice-d2"), stack.device("bob-b1"))
      stack.pair(d1, d2) // self pair
      stack.pair(b1, d1); stack.pair(b1, d2)
      b1.send(d1, "to d1"); b1.send(d2, "to d2")
      d1.send(b1, "from d1"); d2.send(b1, "from d2")
      d1.send(d2, "d1 to d2")
      stack.run(Seq(d1, d2, b1), 1, 60)()
      assert(d1.texts.contains("to d1") && d2.texts.toSet == Set("to d2", "d1 to d2"))
      assert(b1.texts.toSet == Set("from d1", "from d2"), "traffic flowed through the server")

      for d <- Seq(d1, d2) do
        for (what, rounds) <- Seq(
            "write" -> d.ops.writes.map(_._1),
            "read" -> d.ops.reads.map(_._1),
            "signal" -> d.ops.signals,
            "digest fetch" -> d.ops.digests.map(_._1)
          )
        do assert(rounds.toSeq == (1L to 60L), s"${d.name}: one $what per round")

      assert(d1.ops.writes.map(_._2).toSet.intersect(d2.ops.writes.map(_._2).toSet).isEmpty)
      assert(d1.ops.reads.map(_._2).toSet.intersect(d2.ops.reads.map(_._2).toSet).isEmpty)
      assert(d1.ops.writes.map(_._3).toSet.intersect(d2.ops.writes.map(_._3).toSet).isEmpty)
      assert(d1.ops.digests.map(_._2).toSet == Set(tag(d1)))
      assert(d2.ops.digests.map(_._2).toSet == Set(tag(d2)))
    finally stack.close()

  test("two-device delivery over a server round: one send reaches both devices and the sibling"):
    pendingUntilFixed {
      val stack = RoundStack()
      try
        val (d1, d2) = (stack.device("alice-d1"), stack.device("alice-d2"))
        val (b1, b2) = (stack.device("bob-b1"), stack.device("bob-b2"))
        for x <- Seq(d1, d2); y <- Seq(b1, b2) do stack.pair(x, y)
        stack.pair(d1, d2); stack.pair(b1, b2)
        for x <- Seq(d1, d2); y <- Seq(b1, b2) do
          md.assign(x, y, "bob"); md.assign(y, x, "alice")
        md.assign(d1, d2, "self"); md.assign(d2, d1, "self")
        md.assign(b1, b2, "self"); md.assign(b2, b1, "self")
        md.sendToContact(b1, "alice", "hello alice")
        md.sendToContact(d1, "bob", "hello bob")
        stack.run(Seq(d1, d2, b1, b2), 1, 120)()
        assert(d1.texts.contains("hello alice") && d2.texts.contains("hello alice"))
        assert(b1.texts.contains("hello bob") && b2.texts.contains("hello bob"))
        assert(d2.sentCopies.contains(("bob", "hello bob")), "d2 holds the sent-copy")
      finally stack.close()
    }

  test("linking over a server round: a new device ends with one pair to every other device"):
    pendingUntilFixed {
      val stack = RoundStack()
      try
        val (d1, d2) = (stack.device("alice-d1"), stack.device("alice-d2"))
        val (b1, b2) = (stack.device("bob-b1"), stack.device("bob-b2"))
        stack.pair(d1, b1); stack.pair(d1, b2); stack.pair(b1, b2)
        md.link(d1, d2)
        stack.run(Seq(d1, d2, b1, b2), 1, 400)()
        val all = Seq(d1, d2, b1, b2)
        for d <- all do
          val expected = all.filterNot(_ eq d).map(x => RoundStack.hex(x.label)).toSet
          assert(md.pairedLabels(d) == expected, s"${d.name}: exactly one pair with every device")
      finally stack.close()
    }

  test("partition over a server round: a contact rename made apart reaches the sibling"):
    pendingUntilFixed {
      val stack = RoundStack()
      try
        val (d1, d2, b1) =
          (stack.device("alice-d1"), stack.device("alice-d2"), stack.device("bob-b1"))
        stack.pair(d1, b1)
        md.link(d1, d2)
        stack.run(Seq(d1, d2, b1), 1, 400)()
        md.renameContact(d1, "bob", "Bobby")
        stack.run(Seq(d1, b1), 401, 450)() // d2 away
        stack.run(Seq(d1, d2, b1), 451, 700)()
        assert(md.contacts(d2).contains("Bobby"), "the rename reached d2 after the partition")
      finally stack.close()
    }
