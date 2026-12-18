package engine

import engine.PqTestKit.FakeBackend
import org.scalatest.funsuite.AnyFunSuite

import scala.collection.mutable

/** T045: contacts, fan-out and sent-copies (design/multi-device.md §4.2, §4.4), on both platforms.
  * Pairs are made by hand; linking and introductions are T044. */
class ContactsCrossSpec extends AnyFunSuite:

  private final class Net:
    val be = FakeBackend()
    private var n = 0
    final class Dev(val name: String):
      val label: Array[Byte] = name.getBytes("UTF-8")
      val engine: Engine = Engine(Some(be.transport()), clientLabel = label)
      val texts = mutable.ArrayBuffer.empty[(String, String)] // (pairId, text)
      val copies = mutable.ArrayBuffer.empty[(String, String, String)] // (pairId, contact, text)
      def tick(r: Long): Unit =
        engine.tick(r).left.foreach(e => fail(s"$name tick $r: $e"))
        engine.drainEvents().foreach {
          case EngineEvent.MessageReceived(p, t, _) => texts += ((p, t))
          case EngineEvent.SentCopyReceived(p, c, t, _) => copies += ((p, c, t))
          case _ => ()
        }
    def dev(name: String) = Dev(name)
    def pair(a: Dev, b: Dev): String =
      n += 1
      val s = s"oob-$n".getBytes("UTF-8")
      val pid =
        a.engine.addBuddy(s, BuddyRole.Initiator, peerNotifyLabel = b.label).toOption.get.pairId
      b.engine.addBuddy(s, BuddyRole.Responder, peerNotifyLabel = a.label).toOption.get
      a.engine.confirmBuddy(pid, matched = true).toOption.get
      b.engine.confirmBuddy(pid, matched = true).toOption.get
      a.engine.drainEvents(); b.engine.drainEvents()
      pid
    def run(ds: Seq[Dev], from: Long, to: Long): Unit = for r <- from to to do ds.foreach(_.tick(r))

  test("sendToContact reaches every device of the contact, and each sibling gets a sent-copy"):
    val net = Net()
    val Seq(d1, d2, d3) = Seq("d1", "d2", "d3").map(net.dev)
    val Seq(b1, b2) = Seq("b1", "b2").map(net.dev)
    val s12 = net.pair(d1, d2); val s13 = net.pair(d1, d3)
    val p1 = net.pair(d1, b1); val p2 = net.pair(d1, b2)
    d1.engine.assignSelf(s12); d1.engine.assignSelf(s13)
    d2.engine.assignSelf(s12); d3.engine.assignSelf(s13)
    d1.engine.assignContact(p1, "bob"); d1.engine.assignContact(p2, "bob")

    assert(d1.engine.sendToContact("bob", "hello bob") == Right(4), "2 devices + 2 sent-copies")
    net.run(Seq(d1, d2, d3, b1, b2), 1, 60)
    assert(b1.texts.map(_._2) == Seq("hello bob") && b2.texts.map(_._2) == Seq("hello bob"))
    assert(d2.copies.map(c => (c._2, c._3)) == Seq(("bob", "hello bob")))
    assert(d3.copies.map(c => (c._2, c._3)) == Seq(("bob", "hello bob")))
    assert(d2.texts.isEmpty && d3.texts.isEmpty, "a sent-copy is not an incoming message")
    assert(d1.engine.contacts == Map("bob" -> Set(p1, p2), Engine.SelfContact -> Set(s12, s13)))

  test("a sent-copy from a contact's pair is dropped, and that pair keeps working"):
    val net = Net()
    val (d1, m1, v1) = (net.dev("d1"), net.dev("m1"), net.dev("v1"))
    // m1 initiates both pairs: a pair's responder can't send until the initiator's first message
    // arrives (DoubleRatchet.canSend), and here m1 is the one sending.
    val p = net.pair(m1, d1)
    val q = net.pair(m1, v1)
    d1.engine.assignContact(p, "mallory") // to d1, m1 is mallory
    // Mallory claims d1 as her own device, so her fan-out sends d1 a forged "sent-copy".
    m1.engine.assignSelf(p)
    m1.engine.assignContact(q, "victim")
    assert(m1.engine.sendToContact("victim", "forged") == Right(2)) // v1 + the "sent-copy" to d1
    m1.engine.sendMessage(p, "still delivered")
    net.run(Seq(d1, m1, v1), 1, 80)
    assert(v1.texts.map(_._2) == Seq("forged"))
    assert(d1.copies.isEmpty, "d1 drops a sent-copy arriving on a contact's pair")
    assert(d1.texts.map(_._2) == Seq("still delivered"), "and the pair is not wedged")

  test("errors: unknown contact, empty name, unconfirmed pair; nothing queued on a too-long send"):
    val net = Net()
    val (d1, d2, b1) = (net.dev("d1"), net.dev("d2"), net.dev("b1"))
    val s = net.pair(d1, d2); val p = net.pair(d1, b1)
    assert(d1.engine.sendToContact("nobody", "x").left.map(_.code) == Left("unknown_contact"))
    assert(d1.engine.assignContact(p, "").left.map(_.code) == Left("invalid_arg"))
    assert(d1.engine.assignContact("no-such-pair", "bob").left.map(_.code) == Left("unknown_pair"))
    d1.engine.assignContact(p, "bob"); d1.engine.assignSelf(s)
    // The text fits on its own, but the sent-copy (with the contact name) does not: all or nothing.
    val nearMax = "x" * (DoubleRatchet.InnerSize - 16 - 2 - 1)
    assert(d1.engine.sendToContact("bob", nearMax).left.map(_.code) == Left("message_too_long"))
    assert(d1.engine.sendMessage(p, "first") == Right(1), "nothing was queued to bob's device")
    assert(d1.engine.sendMessage(s, "first") == Right(1), "nor to the sibling")

  test("removing a buddy drops it from its contact"):
    val net = Net()
    val (d1, b1) = (net.dev("d1"), net.dev("b1"))
    val p = net.pair(d1, b1)
    d1.engine.assignContact(p, "bob")
    d1.engine.removeBuddy(p)
    assert(d1.engine.contacts.isEmpty)
    assert(d1.engine.sendToContact("bob", "x").left.map(_.code) == Left("unknown_contact"))

  test("the JSON API: assignContact, assignSelf, sendToContact, contacts, and the sentCopy event"):
    val net = Net()
    val (d1, d2, b1) = (net.dev("d1"), net.dev("d2"), net.dev("b1"))
    val s = net.pair(d1, d2); val p = net.pair(d1, b1)
    def call(e: Engine, cmd: String, args: ujson.Obj) =
      ujson.read(
        EngineCodec(e).handle(
          ujson.Obj("apiVersion" -> "1", "command" -> cmd, "args" -> args).render()
        )
      )
    assert(
      !call(d1.engine, "assignContact", ujson.Obj("pairId" -> p, "contact" -> "bob")).obj
        .contains("error")
    )
    assert(!call(d1.engine, "assignSelf", ujson.Obj("pairId" -> s)).obj.contains("error"))
    assert(!call(d2.engine, "assignSelf", ujson.Obj("pairId" -> s)).obj.contains("error"))
    assert(
      call(d1.engine, "contacts", ujson.Obj())("result") == ujson.Obj(
        "bob" -> ujson.Arr(p),
        "self" -> ujson.Arr(s)
      )
    )
    assert(
      call(d1.engine, "sendToContact", ujson.Obj("contact" -> "bob", "plaintext" -> "hi"))(
        "result"
      )("queued").num == 2
    )
    val events = (1L to 40L).flatMap { r =>
      d1.tick(r); b1.tick(r)
      call(d2.engine, "tick", ujson.Obj("roundId" -> r.toDouble))("events").arr.toSeq
    }
    val copy = events.find(_("event").str == "sentCopy").getOrElse(fail(s"no sentCopy in $events"))
    assert(copy("contact").str == "bob" && copy("plaintext").str == "hi" && copy("pairId").str == s)

  test("limits: at most MaxDevices devices per contact, MaxDevices - 1 of your own"):
    val net = Net()
    val d1 = net.dev("d1")
    val bobs = (1 to buddy.Buddy.MaxDevices + 1).map(i => net.dev(s"b$i"))
    val pids = bobs.map(net.pair(d1, _))
    pids
      .take(buddy.Buddy.MaxDevices)
      .foreach(p => assert(d1.engine.assignContact(p, "bob").isRight))
    assert(d1.engine.assignContact(pids.last, "bob").left.map(_.code) == Left("device_limit"))
    assert(d1.engine.assignContact(pids.head, "bob").isRight, "re-assigning a member is fine")
    val own = (1 to buddy.Buddy.MaxDevices).map(i => net.pair(d1, net.dev(s"own$i")))
    own.take(buddy.Buddy.MaxDevices - 1).foreach(p => assert(d1.engine.assignSelf(p).isRight))
    assert(d1.engine.assignSelf(own.last).left.map(_.code) == Left("device_limit"), "d1 is the 4th")

  test("limits: at most MaxBuddies contacts"):
    val net = Net()
    val d1 = net.dev("d1")
    val pids = (0 to buddy.Buddy.MaxBuddies).map(i => net.pair(d1, net.dev(s"c$i")))
    pids
      .take(buddy.Buddy.MaxBuddies)
      .zipWithIndex
      .foreach((p, i) => assert(d1.engine.assignContact(p, s"contact$i").isRight))
    assert(
      d1.engine.assignContact(pids.last, "one too many").left.map(_.code) == Left("contact_limit")
    )
    assert(
      d1.engine.assignContact(pids.last, "contact0").isRight,
      "an existing contact still takes devices"
    )
