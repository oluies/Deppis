// Pinned dependency versions (Constitution XI), in the metabuild so they are reliably in scope for
// build.sbt under the sbt 2.0 Scala 3 metabuild (a `build.sbt`-local object scopes inconsistently).
object V {
  val scalatest = "3.3.0-alpha.2"
  val scalatestPlus = "3.3.0.0-alpha.2"
  val upickle = "4.4.3"
  // The service provider's persistent store (design/offline-delegation.md §5): ONE JDBC store, written
  // against Postgres SQL. H2 (pure Java, no native library) runs it embedded, in PostgreSQL mode, as
  // the default single-node store; the Postgres driver serves a real deployment with the same code.
  val h2 = "2.6.260"
  val postgresJdbc = "42.7.15"
  // ScalaPB runtime, and the grpc-java version `transport` puts on the classpath beside it
  // (grpc-netty-shaded + grpc-inprocess). Both were formerly read from `scalapb.compiler.Version`,
  // but ScalaPB's compilerplugin is no longer on the sbt 2.0 metabuild classpath (codegen runs
  // sandboxed — see project/plugins.sbt), so they are pinned here directly.
  //
  // These two are NOT in step, and that is worth stating rather than implying otherwise.
  // BASELINE: scalapb-runtime-grpc declares grpc-stub / grpc-protobuf at the version
  // `grpcJavaBaseline` records, for the `scalapb` version above (read from its POM; re-check it if
  // `scalapb` moves). `grpcJava` STARTED equal to
  // that baseline — #31 pinned 1.62.2 — and Scala Steward has moved it independently since,
  // because Steward tracks the `io.grpc` artifacts directly and knows nothing about what ScalaPB
  // declares. Compare the baseline with `grpcJava` below for the current gap.
  //
  // KEEP ALL io.grpc ARTIFACTS AT ONE VERSION, at or above the baseline. When a `scalapb` bump moves
  // the baseline past `grpcJava`, scalapb-runtime-grpc drags grpc-api forward while grpc-netty-shaded
  // and grpc-inprocess stay behind, and the mix fails at runtime with NoSuchMethodError (seen with
  // scalapb 0.11.22 → grpc-java 1.86.0 against grpcJava 1.85.1:
  // ClientStreamTracer.recordAttemptDelayStart). Such a bump must raise `grpcJava` in the same PR.
  //
  // No count or PR list is recorded here ON PURPOSE. Steward's bumps are a one-line +1/-1 on the
  // `val` and never touch this comment, so any tally written here goes stale at the next bump —
  // which is exactly how the earlier wording ("the grpc-java version it targets") became false,
  // and then how its replacement went stale one day later. The version literals below, and the
  // check that verifies them, are the only things that have to be right.
  //
  // CI ENFORCES the baseline: scripts/check-scalapb-grpc-pin.py (Hygiene job) reads
  // scalapb-runtime-grpc's published POM at `scalapb` and fails if `grpcJavaBaseline` disagrees,
  // or if `grpcJava` ever drops BELOW it. Deliberately NOT an equality check against `grpcJava` —
  // the forward eviction is intended, so a Steward grpc bump PASSES. What goes red is a `scalapb`
  // bump that moves ScalaPB's own grpc target, which is the moment a human must re-confirm the
  // eviction and move the baseline in the same commit. That is a narrower gate than `bcBom` +
  // check-bc-bom.py a few lines down, which red-flags any one-sided BouncyCastle bump, because a
  // mixed BC set is genuinely unsupported whereas running ahead of ScalaPB's grpc target is not.
  //
  // What NO version check can catch: scalapb-runtime-grpc using a grpc-java API that a later 1.x
  // changed or that was @ExperimentalApi. That is a runtime NoSuchMethodError, and only
  // `transport`'s suite and the cross-process integration job exercise it. The gate narrows the
  // silent-drift window; it does not settle the compatibility question.
  val scalapb = "1.0.0"
  // The grpc-java scalapb-runtime-grpc at `scalapb` is COMPILED against, verified against its POM
  // by the hygiene check. Move it only together with a `scalapb` bump that changes it.
  val grpcJavaBaseline = "1.86.0"
  val grpcJava = "1.86.0"
  // The audited Signal double-ratchet (Rust core + JNI bindings). Constitution I: we wrap this and
  // never reimplement the ratchet, so keeping it current is a security concern, not just hygiene.
  val libsignal = "0.86.5"
  // Pekko typed actors — the round-orchestration skeleton for the networked TLS server (T020).
  val pekko = "2.0.0"
  // Bouncy Castle — generates the dev self-signed TLS cert (T020); netty's built-in generator uses
  // sun.security internals removed in modern JDKs. Vetted lib (Constitution I). bctls also supplies
  // the RFC 10024 hybrid TLS group (transport/.../PqTls.scala).
  //
  // ONE KEY PER ARTIFACT, deliberately. BouncyCastle versions these four independently — bcprov
  // ships patch releases the others do not (1.85.2), and bctls did the same (1.86.1). A single shared
  // key could only ever take a version ALL FOUR publish, so every artifact-only patch produced an
  // unbuildable Steward PR: bcprov 1.85.2 before, bctls 1.86.1 as #147. Separate keys let each move
  // to what actually exists.
  //
  // The SOURCE OF TRUTH for which combination is supported is BouncyCastle's own BOM,
  // org.bouncycastle:bc-jdk18on-bom. `bcBom` names the BOM version these four claim to match, and
  // CI ENFORCES it (scripts/check-bc-bom.py, in the Hygiene job): any key that disagrees with that
  // BOM's pins fails the build. Currently bc-jdk18on-bom 1.87: all four at 1.87. (1.86.2 was a mixed
  // set — bcprov/bcpkix/bcutil 1.86, bctls 1.86.2 — which BC's BOM also sanctioned.)
  //
  // Steward does not track bcBom (it is not a dependency), so a Steward PR bumping any BC key will go
  // RED on that check. Deliberately: every BC bump then needs a human to find the BOM that sanctions
  // the new set and set bcBom plus all four keys to match, in the same PR. #167 is the worked
  // example: Steward proposed bctls 1.86.2 alone, the check rejected it against BOM 1.86.1, and
  // bc-jdk18on-bom 1.86.2 turned out to sanction exactly that set (bctls 1.86.2, the other three
  // unchanged at 1.86), so only bcBom had to move with it.
  //
  // WHY bctls once ran ahead of the other three: 1.86's multi-release jar threw NoSuchMethodError
  // because its versions/9 SSLEngineUtil.create disagreed with the caller's expected return type.
  // 1.86.1 fixed that (upstream bcgit/bc-java#2448), and 1.86.2 and 1.87 keep it — re-checked with
  // javap on the 1.87 jar: both versions/9 SSLEngineUtil.create overloads return
  // javax.net.ssl.SSLEngine, matching the base copy. Worth re-running that javap check on any future bctls bump, since the failure is a
  // runtime NoSuchMethodError rather than anything a compile would catch.
  val bcBom = "1.87"
  val bcprov = "1.87"
  val bcpkix = "1.87"
  val bctls = "1.87"
  val bcutil = "1.87"

  // ---- benchmark stack (bench/ + sidecar-scala) ----
  // Gatling: the load driver. It publishes UNSUFFIXED artifacts that are Scala 2.13-compiled;
  // Scala 3 consumes them directly. `gatling-grpc` is FIRST-PARTY as of this line (built on
  // grpc-netty), so no third-party plugin is involved.
  val gatling = "3.17.0"
  // http4s-grpc: a pure-Scala gRPC implementation on http4s — no grpc-java — which is why it, and
  // not fs2-grpc, is what cross-publishes for Scala Native. 0.5.0 was built against http4s 0.23.39
  // and scalapb-runtime 1.0.0, which are exactly the pins here (V.http4s, V.scalapb). Either may
  // sit patch versions ahead of what http4s-grpc was built against: both lines keep binary
  // compatibility across patches, so newer pins evict upward cleanly. A MINOR (or, for scalapb,
  // MAJOR) move is not compatible: sbt's eviction check fails the build, as it did when scalapb
  // went to 1.0.0 against http4s-grpc 0.4.0 (built on 0.11.20). Move `http4sGrpc` in the same PR.
  val http4sGrpc = "0.5.0"
  val http4s = "0.23.39"
  val catsEffect = "3.7.1"
  val fs2 = "3.13.0"
  val log4cats = "2.8.0" // the newest that publishes for BOTH jvm and native0.5 (2.7.1 is jvm-only)
  val munit = "1.3.7" // match what munit-cats-effect pulls, or Native evicts on test-interface
  val munitCatsEffect = "2.2.1"
}
