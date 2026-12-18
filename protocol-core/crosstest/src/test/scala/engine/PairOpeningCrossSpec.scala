package engine

import engine.PqTestKit.{FakeBackend, hex}
import org.scalatest.funsuite.AnyFunSuite

import scala.collection.mutable

/** Opening a pair (found by T045's multi-device tests): a double-ratchet responder has no sending
  * chain until the initiator's first frame reaches it, so a responder that wants to write first
  * could not — its message waited until the initiator happened to send something, possibly forever.
  * The initiator now keeps offering an ack-only "opening" frame in otherwise-cover slots until it
  * hears from the responder, and the responder answers that first frame once. Both platforms. */
class PairOpeningCrossSpec extends AnyFunSuite:

  /** A transport that records which receiver label each round's signal went to. */
  private final class Watched(inner: RoundTransport) extends RoundTransport:
    var round = 0L
    val signalTo = mutable.ArrayBuffer.empty[(Long, String)]
    def submit(token: Array[Byte], frame: Array[Byte]): Boolean = inner.submit(token, frame)
    def retrieve(token: Array[Byte]): Option[Array[Byte]] = inner.retrieve(token)
    override def signal(roundId: Long, label: Array[Byte], bit: Int): Unit =
      signalTo += ((round, hex(label))); inner.signal(roundId, label, bit)
    def fetchDigest(roundId: Long, clientLabel: Array[Byte]): Array[Byte] =
      inner.fetchDigest(roundId, clientLabel)

  private final class Net:
    val be = FakeBackend()
    private var n = 0
    final class Dev(val name: String):
      val label: Array[Byte] = name.getBytes("UTF-8")
      val t = Watched(be.transport())
      val engine: Engine = Engine(Some(t), clientLabel = label)
      val texts = mutable.ArrayBuffer.empty[(String, Long)]
      def tick(r: Long): Unit =
        t.round = r
        engine.tick(r).left.foreach(e => fail(s"$name tick $r: $e"))
        engine.drainEvents().foreach {
          case EngineEvent.MessageReceived(_, s, _) => texts += ((s, r))
          case _ => ()
        }

      /** Rounds in which this device signalled `peer` (a real frame to it, not a decoy). */
      def signalledTo(peer: Dev): Seq[Long] =
        t.signalTo.collect { case (r, l) if l == hex(NotifyDigest.labelTag(peer.label)) => r }.toSeq
    def dev(name: String) = Dev(name)

    /** `ini` initiates, `res` responds. */
    def pair(ini: Dev, res: Dev): String =
      n += 1
      val s = s"oob-$n".getBytes("UTF-8")
      val pid =
        ini.engine.addBuddy(s, BuddyRole.Initiator, peerNotifyLabel = res.label).toOption.get.pairId
      res.engine.addBuddy(s, BuddyRole.Responder, peerNotifyLabel = ini.label).toOption.get
      ini.engine.confirmBuddy(pid, matched = true).toOption.get
      res.engine.confirmBuddy(pid, matched = true).toOption.get
      ini.engine.drainEvents(); res.engine.drainEvents()
      pid
    def run(ds: Seq[Dev], from: Long, to: Long): Unit = for r <- from to to do ds.foreach(_.tick(r))

  test("the responder can write first, though the initiator never sends anything real"):
    val net = Net()
    val (a, b) = (net.dev("alice"), net.dev("bob"))
    val pid = net.pair(a, b)
    assert(b.engine.sendMessage(pid, "bob speaks first") == Right(1))
    net.run(Seq(a, b), 1, 20)
    assert(a.texts.map(_._1) == Seq("bob speaks first"))

  test("a responder offline while the pair opened still opens it when it returns"):
    val net = Net()
    val (a, b) = (net.dev("alice"), net.dev("bob"))
    val pid = net.pair(a, b)
    net.run(Seq(a), 1, 50) // bob away: alice's opening frames go unread
    b.engine.sendMessage(pid, "back now")
    net.run(Seq(a, b), 51, 80)
    assert(a.texts.map(_._1) == Seq("back now"))

  test("once open, the initiator's idle rounds go back to decoys"):
    val net = Net()
    val (a, b) = (net.dev("alice"), net.dev("bob"))
    net.pair(a, b)
    net.run(Seq(a, b), 1, 20) // opens within a few rounds
    val opened = a.signalledTo(b)
    assert(opened.nonEmpty && opened.max < 10, s"opening frames only at the start: $opened")
    net.run(Seq(a, b), 21, 120)
    assert(a.signalledTo(b) == opened, "no frames to bob after the pair opened (nothing to send)")
    assert(b.signalledTo(a).size <= 2, "bob answered the opening once (plus at most one retry)")

  test("an unopened pair whose responder stays offline never delays a real ack"):
    val net = Net()
    val (a, gone, c) = (net.dev("alice"), net.dev("gone"), net.dev("carol"))
    net.pair(a, gone) // alice initiates; `gone` never comes online
    val pc = net.pair(c, a) // carol initiates her pair with alice
    for i <- 1 to 5 do c.engine.sendMessage(pc, s"c$i")
    net.run(Seq(a, c), 1, 60)
    // Stop-and-wait: carol's next message only goes once alice acks the previous one, so five in
    // order within 60 rounds means alice's acks kept flowing despite the stuck opening.
    assert(a.texts.map(_._1) == (1 to 5).map(i => s"c$i"))
