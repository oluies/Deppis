package engine

import engine.PqTestKit.FakeBackend
import org.scalatest.funsuite.AnyFunSuite

import scala.collection.mutable

/** T044, first slice: explicit introductions (design/multi-device.md §4.3) on both platforms. The
  * introducer relays the two devices' public X25519 shares and never holds the new pair's secret;
  * authority is scoped to the pair a message arrives on; races keep the smaller introducer label.
  * The standing rule that decides WHEN to introduce comes in the next slice. */
class IntroductionsCrossSpec extends AnyFunSuite:

  private final class Net:
    val be = FakeBackend()
    private var n = 0
    final class Dev(val name: String):
      val label: Array[Byte] = name.getBytes("UTF-8")
      val engine: Engine = Engine(Some(be.transport()), clientLabel = label)
      val texts = mutable.ArrayBuffer.empty[(String, String)]
      val introduced = mutable.ArrayBuffer.empty[(String, String)] // (pairId, contact)
      val rejected = mutable.ArrayBuffer.empty[String]
      def tick(r: Long): Unit =
        engine.tick(r).left.foreach(e => fail(s"$name tick $r: $e"))
        engine.drainEvents().foreach {
          case EngineEvent.MessageReceived(p, t, _) => texts += ((p, t))
          case EngineEvent.DeviceIntroduced(p, c) => introduced += ((p, c))
          case EngineEvent.IntroductionRejected(p) => rejected += p
          case _ => ()
        }
      def labels: Set[String] = engine.pairedLabels.map(b => new String(b, "UTF-8")).toSet
    def dev(name: String) = Dev(name)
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
    def run(ds: Seq[Net#Dev], from: Long, to: Long): Unit =
      for r <- from to to do ds.foreach(_.tick(r))

  /** alice: d1 (introducer) and d2 (new), self-paired; bob: b1, paired with d1 only. */
  private def aliceAndBob() =
    val net = Net()
    val (d1, d2, b1) = (net.dev("d1"), net.dev("d2"), net.dev("b1"))
    val self = net.pair(d1, d2)
    val db = net.pair(d1, b1)
    d1.engine.assignSelf(self); d2.engine.assignSelf(self)
    d1.engine.assignContact(db, "bob"); b1.engine.assignContact(db, "alice")
    (net, d1, d2, b1, self, db)

  test("an introduction pairs the sibling with the contact device, and the pair works both ways"):
    val (net, d1, d2, b1, self, db) = aliceAndBob()
    assert(d1.engine.introduce(self, db) == Right(()))
    net.run(Seq(d1, d2, b1), 1, 60)
    assert(d2.labels == Set("d1", "b1") && b1.labels == Set("d1", "d2"), "d2 and b1 now paired")
    val Seq((pd2, c2)) = d2.introduced.toSeq
    val Seq((pb1, c1)) = b1.introduced.toSeq
    assert(pd2 == pb1, "the same pair at both ends")
    assert(c2 == "bob" && c1 == "alice", "filed under the right contact at each end")
    assert(b1.engine.contacts("alice") == Set(db, pb1), "bob now sees two devices of alice")
    d2.engine.sendMessage(pd2, "d2 to b1"); b1.engine.sendMessage(pb1, "b1 to d2")
    net.run(Seq(d1, d2, b1), 61, 120)
    assert(b1.texts.map(_._2) == Seq("d2 to b1") && d2.texts.map(_._2) == Seq("b1 to d2"))

  test("the introducer never holds a secret; the participants wipe theirs once paired"):
    val (net, d1, d2, b1, self, db) = aliceAndBob()
    d1.engine.introduce(self, db)
    for r <- 1L to 60L do
      Seq(d1, d2, b1).foreach(_.tick(r))
      assert(d1.engine.introSecretsHeld == 0, s"round $r: the introducer holds no secret")
    assert(d2.engine.introSecretsHeld == 0 && b1.engine.introSecretsHeld == 0)
    assert(d2.introduced.nonEmpty, "and the introduction completed")

  test("two siblings introduced to each other become a self pair"):
    val net = Net()
    val Seq(d1, d2, d3) = Seq("d1", "d2", "d3").map(net.dev)
    val s2 = net.pair(d1, d2); val s3 = net.pair(d1, d3)
    Seq(d1 -> s2, d2 -> s2, d1 -> s3, d3 -> s3).foreach((d, p) => d.engine.assignSelf(p))
    d1.engine.introduce(s2, s3)
    net.run(Seq(d1, d2, d3), 1, 60)
    assert(d2.introduced.map(_._2) == Seq("self") && d3.introduced.map(_._2) == Seq("self"))
    assert(d2.labels == Set("d1", "d3") && d3.labels == Set("d1", "d2"))

  test("a contact may introduce its own new device; it is filed under that contact"):
    val net = Net()
    val (d1, m1, m2) = (net.dev("d1"), net.dev("m1"), net.dev("m2"))
    val dm = net.pair(m1, d1); val mm = net.pair(m1, m2)
    d1.engine.assignContact(dm, "mallory")
    m1.engine.assignContact(dm, "alice"); m1.engine.assignSelf(mm); m2.engine.assignSelf(mm)
    m1.engine.introduce(mm, dm) // m2 is mallory's own new device
    net.run(Seq(d1, m1, m2), 1, 60)
    assert(d1.introduced.map(_._2) == Seq("mallory") && d1.rejected.isEmpty)

  test("authority: a contact naming a contact (or self) in an INTRO is rejected"):
    val net = Net()
    val (d1, m1, v1) = (net.dev("d1"), net.dev("m1"), net.dev("v1"))
    val dm = net.pair(m1, d1); val mv = net.pair(m1, v1)
    d1.engine.assignContact(dm, "mallory")
    // Mallory claims d1 as her own device, so her honest `introduce` sends d1 an INTRO that names
    // a contact. d1 knows that pair as mallory's and refuses.
    m1.engine.assignSelf(dm); m1.engine.assignContact(mv, "victim")
    assert(m1.engine.introduce(dm, mv) == Right(()))
    net.run(Seq(d1, m1, v1), 1, 60)
    assert(d1.rejected.toSeq == Seq(dm), "rejected, and the user is told")
    assert(d1.labels == Set("m1") && d1.engine.introSecretsHeld == 0, "no pair, no key held")

  test("races: two introducers of the same pair leave exactly one working pair"):
    val net = Net()
    val Seq(d1, d2, d3) = Seq("d1", "d2", "d3").map(net.dev)
    val b1 = net.dev("b1")
    val s13 = net.pair(d1, d3); val s23 = net.pair(d2, d3)
    val p1 = net.pair(d1, b1); val p2 = net.pair(d2, b1)
    Seq(d1 -> s13, d3 -> s13, d2 -> s23, d3 -> s23).foreach((d, p) => d.engine.assignSelf(p))
    d1.engine.assignContact(p1, "bob"); d2.engine.assignContact(p2, "bob")
    b1.engine.assignContact(p1, "alice"); b1.engine.assignContact(p2, "alice")
    d1.engine.introduce(s13, p1); d2.engine.introduce(s23, p2) // both introduce d3 to b1
    net.run(Seq(d1, d2, d3, b1), 1, 120)
    assert(d3.introduced.size == 1 && b1.introduced.size == 1, "one introduction completed")
    assert(d3.introduced.head._1 == b1.introduced.head._1, "and it is the same pair")
    val pid = d3.introduced.head._1
    b1.engine.sendMessage(pid, "after the race")
    net.run(Seq(d1, d2, d3, b1), 121, 180)
    assert(d3.texts.map(_._2) == Seq("after the race"))

  test("an introduction a participant never answers is cancelled after H rounds"):
    val (net, d1, d2, b1, self, db) = aliceAndBob()
    d1.engine.introduce(self, db)
    val h = Delegation.HorizonRounds.toLong
    net.run(Seq(d1, d2), 1, h + 30) // b1 stays offline throughout
    assert(d2.engine.introSecretsHeld == 0, "d2 was told to discard its key")
    assert(d2.introduced.isEmpty && d2.labels == Set("d1"))

  test("the JSON API: introduce, and the deviceIntroduced event"):
    val (net, d1, d2, b1, self, db) = aliceAndBob()
    val res = ujson.read(
      EngineCodec(d1.engine).handle(
        ujson
          .Obj(
            "apiVersion" -> "1",
            "command" -> "introduce",
            "args" -> ujson.Obj("siblingPairId" -> self, "pairId" -> db)
          )
          .render()
      )
    )
    assert(!res.obj.contains("error"), res)
    val events = (1L to 60L).flatMap { r =>
      d1.tick(r); b1.tick(r)
      ujson
        .read(
          EngineCodec(d2.engine).handle(
            ujson
              .Obj(
                "apiVersion" -> "1",
                "command" -> "tick",
                "args" -> ujson.Obj("roundId" -> r.toDouble)
              )
              .render()
          )
        )("events")
        .arr
        .toSeq
    }
    val ev = events.find(_("event").str == "deviceIntroduced").getOrElse(fail(s"none in $events"))
    assert(ev("contact").str == "bob")
