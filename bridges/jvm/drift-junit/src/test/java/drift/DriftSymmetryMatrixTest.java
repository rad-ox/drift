package drift;

import static org.junit.jupiter.api.Assertions.*;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

class DriftSymmetryMatrixTest {
    @TempDir Path dir;
    private String oldResolved;
    private String oldEvents;
    private String oldStrict;

    // Public test-vector bytes live only in SUT memory — never in contracts, events, or receipts.
    private static final Map<String, byte[]> PUBLIC_KEYS = Map.of(
            "pubvec-k0", "public-test-vector-k0".getBytes(StandardCharsets.UTF_8),
            "pubvec-k1", "public-test-vector-k1".getBytes(StandardCharsets.UTF_8));

    @BeforeEach
    void setUp() {
        Drift.clearViews();
        Drift.resetStandalone();
        oldResolved = System.getProperty(Drift.RESOLVED);
        oldEvents = System.getProperty(DriftListener.EVENTS);
        oldStrict = System.getProperty("drift.strictWhen");
    }

    @AfterEach
    void tearDown() {
        Drift.end();
        Drift.resetStandalone();
        restore(Drift.RESOLVED, oldResolved);
        restore(DriftListener.EVENTS, oldEvents);
        restore("drift.strictWhen", oldStrict);
    }

    private static void restore(String key, String value) {
        if (value == null) System.clearProperty(key);
        else System.setProperty(key, value);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static String sha256Hex(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return hex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
    }

    private static String hmacSha256Hex(byte[] key, String msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return hex(mac.doFinal(msg.getBytes(StandardCharsets.UTF_8)));
    }

    private static Map<String, Object> sutA16(String ref, String decoy, String mode) throws Exception {
        String out;
        if ("hardcoded_a0".equals(mode)) {
            out = sha256Hex("{\"id\":1,\"rev\":2}");
        } else {
            @SuppressWarnings("unchecked")
            Map<String, Object> parsed = (Map<String, Object>) Json.parse(ref);
            TreeMap<String, Object> sorted = new TreeMap<>(parsed);
            StringBuilder canon = new StringBuilder("{");
            int idx = 0;
            for (var e : sorted.entrySet()) {
                if (idx++ > 0) canon.append(',');
                canon.append('"').append(e.getKey()).append("\":").append(e.getValue());
            }
            canon.append('}');
            out = "decoy_taint".equals(mode) ? sha256Hex(canon + ":" + decoy) : sha256Hex(canon.toString());
        }
        return Map.of("output", out, "log_fields", Map.of("mode", mode));
    }

    private static Map<String, Object> sutA17(String ref, String decoy, String nonce, String mode) throws Exception {
        int sep = ref.indexOf(':');
        String keyId = ref.substring(0, sep);
        String msg = ref.substring(sep + 1);
        byte[] key = PUBLIC_KEYS.get(keyId);
        String out = switch (mode) {
            case "unkeyed" -> "digest:" + sha256Hex(msg);
            case "decoy_taint" -> "digest:" + hmacSha256Hex(key, "fixture/v1:" + msg + ":" + decoy);
            default -> "digest:" + hmacSha256Hex(key, "fixture/v1:" + msg);
        };
        Map<String, Object> logs = new LinkedHashMap<>();
        logs.put("key_id", keyId);
        logs.put("nonce", nonce);
        if ("secret_leak".equals(mode)) logs.put("raw_secret", "leaked-key-field");
        String nonceOut = "reused_nonce".equals(mode) ? "hmac-ep-a0-d0" : nonce;
        return Map.of("output", out, "nonce_bound", nonceOut, "log_fields", logs);
    }

    private static Map<String, Object> sutA19(String ref, String decoy, String nonce, String mode) {
        String out = "decoy_taint".equals(mode) ? decoy : ref;
        String nonceOut = "reused_nonce".equals(mode) ? "slot-ep-a0-d0" : nonce;
        return Map.of("output", out, "nonce_bound", nonceOut, "log_fields", Map.of("slot_checked", true));
    }

    private static Map<String, Object> sutA18(String input, String mode) {
        RoundingMode rm = "circular_bug".equals(mode) ? RoundingMode.DOWN : RoundingMode.HALF_UP;
        return Map.of("output", new BigDecimal(input).setScale(2, rm).toPlainString());
    }

    private static Path repoRoot() {
        Path p = Path.of("").toAbsolutePath();
        while (p != null && !Files.isRegularFile(p.resolve("profiles/symmetry-matrix@1.toml"))) p = p.getParent();
        return p;
    }

    private static void exec(List<String> cmd, Map<String, String> env, int wantRc) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        if (env != null) pb.environment().putAll(env);
        Process proc = pb.start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int rc = proc.waitFor();
        assertEquals(wantRc, rc, () -> "cmd=" + cmd + "\n" + out);
    }

    @Test
    void symmetryMatricesAndNegativeControlsVerifyThroughJvmBridgeAndVmitParity() throws Exception {
        Path root = repoRoot();
        assertNotNull(root, "repo root with profiles/symmetry-matrix@1.toml must exist");
        Path driftBin = root.resolve(".build/drift");
        Path verifier = root.resolve("scripts/drift_verify.py");
        Assumptions.assumeTrue(Files.isExecutable(driftBin) && Files.isRegularFile(verifier));

        Path area = dir.resolve("area");
        Path cd = Files.createDirectories(area.resolve(".drift/contracts"));
        Path pd = Files.createDirectories(area.resolve(".drift/profiles"));
        Path rd = Files.createDirectories(area.resolve("resolved"));
        Path ev = Files.createDirectories(area.resolve("events"));
        Files.copy(root.resolve("profiles/symmetry-matrix@1.toml"), pd.resolve("symmetry-matrix@1.toml"));
        Files.copy(root.resolve("profiles/library-api@1.toml"), pd.resolve("library-api@1.toml"));

        Path cfg = area.resolve(".drift/config.toml");
        Files.writeString(cfg, "drift = \"0.3\"\nkind = \"config\"\n[area]\nowner = \"owner\"\n"
                + "[policy]\npack = \"core@1\"\napprovers = [\"owner\"]\nproof = \"verified\"\nrequire_observations = true\n");
        Map<String, String> freeEnv = Map.of("DRIFT_EDITION", "free", "DRIFT_NO_OPS_LOG", "1", "DRIFT_NO_CACHE", "1");
        exec(List.of(driftBin.toString(), "approve", cfg.toString(), "--by", "owner", "--at", "2026-12-09T00:00:00Z"), freeEnv, 0);

        List<String> contracts = List.of(
                "a16-canonical-id.toml", "a17-keyed-hmac.toml",
                "a19-configured-slot.toml", "a18-independent-rounding.toml");
        for (String name : contracts) {
            Path dst = cd.resolve(name);
            Files.copy(root.resolve("conformance/symmetry").resolve(name), dst);
            exec(List.of(driftBin.toString(), "approve", dst.toString(), "--by", "owner", "--at", "2026-12-09T00:00:00Z"), freeEnv, 0);
        }
        exec(List.of(driftBin.toString(), "show", cd.toString(), "--as", "json", "--out", rd.toString()), freeEnv, 0);

        System.setProperty(Drift.RESOLVED, rd.toString());
        System.setProperty("drift.strictWhen", "true");
        List<String> cells = List.of("a0-decoy0", "a0-decoy1", "a1-decoy0", "a1-decoy1");

        // 1. Positive runs on all 3 symmetry matrices (A16, A17, A19) + distinct A18 golden control
        Drift.end();
        Path posEv = ev.resolve("jvm-sym.jsonl");
        Drift.resetStandalone();
        System.setProperty(DriftListener.EVENTS, posEv.toString());
        A16Runner.run(cells, "good");
        A17Runner.run(cells, "good");
        A19Runner.run(cells, "good");
        A18Runner.run("good");
        Drift.flushEvents();
        Drift.resetStandalone();

        // Verify Free CLI <-> MIT verifier gate parity (all 4 contracts green)
        Path cliGate = dir.resolve("cli-gate.json");
        execGateToFile(List.of(driftBin.toString(), "gate", cd.toString(), "--config", cfg.toString(), "--events", ev.toString(), "--json"), freeEnv, 0, cliGate);
        exec(List.of("python3", "-B", verifier.toString(), cd.toString(), "--config", cfg.toString(), "--events", ev.toString(), "--compare-gate", cliGate.toString(), "--json"), freeEnv, 0);

        // Zero raw public test-vector leakage in emitted events/sidecars
        for (Path f : Files.list(ev).toList()) {
            String raw = Files.readString(f);
            assertFalse(raw.contains("public-test-vector-k0"), "secret leaked in " + f);
            assertFalse(raw.contains("public-test-vector-k1"), "secret leaked in " + f);
        }

        // 2. Negative controls fail closed locally in JVM bridge
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a16-hc.jsonl"), () -> A16Runner.run(List.of("a1-decoy0"), "hardcoded_a0")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a16-dec.jsonl"), () -> A16Runner.run(List.of("a0-decoy1"), "decoy_taint")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a17-unkeyed.jsonl"), () -> A17Runner.run(List.of("a0-decoy0"), "unkeyed")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a17-leak.jsonl"), () -> A17Runner.run(List.of("a0-decoy0"), "secret_leak")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a19-dec.jsonl"), () -> A19Runner.run(List.of("a0-decoy1"), "decoy_taint")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a19-nonce.jsonl"), () -> A19Runner.run(List.of("a1-decoy1"), "reused_nonce")));
        assertThrows(AssertionError.class, () -> runIsolated(dir.resolve("neg-a18.jsonl"), () -> A18Runner.run("circular_bug")));

        // 3. Negative missing cell (3/4 cells) fails closed in Free CLI <-> MIT verifier parity
        Path missEv = Files.createDirectories(dir.resolve("miss-ev"));
        runIsolated(missEv.resolve("a16.jsonl"), () -> A16Runner.run(cells.subList(0, 3), "good"));
        Path missCli = dir.resolve("miss-cli.json");
        execGateToFile(List.of(driftBin.toString(), "gate", cd.resolve("a16-canonical-id.toml").toString(), "--config", cfg.toString(), "--events", missEv.toString(), "--json"), freeEnv, 1, missCli);
        exec(List.of("python3", "-B", verifier.toString(), cd.resolve("a16-canonical-id.toml").toString(), "--config", cfg.toString(), "--events", missEv.toString(), "--compare-gate", missCli.toString(), "--json"), freeEnv, 1);
    }

    private static final class A16Runner {
        static void run(List<String> cells, String mode) {
            for (String cell : cells) {
                Drift.runCase("a16-canonical-id", cell, "unit", c -> {
                    c.whenString("authority_slot"); c.whenString("decoy_slot");
                    try { c.checkProjection(sutA16(c.whenString("authority_ref"), c.whenString("decoy_input"), mode)); }
                    catch (AssertionError ae) { throw ae; }
                    catch (Exception ex) { throw new RuntimeException(ex); }
                });
            }
        }
    }

    private static final class A17Runner {
        static void run(List<String> cells, String mode) {
            for (String cell : cells) {
                Drift.runCase("a17-keyed-hmac", cell, "unit", c -> {
                    c.whenString("authority_slot"); c.whenString("decoy_slot");
                    try { c.checkProjection(sutA17(c.whenString("authority_ref"), c.whenString("decoy_input"), c.whenString("nonce_epoch"), mode)); }
                    catch (AssertionError ae) { throw ae; }
                    catch (Exception ex) { throw new RuntimeException(ex); }
                });
            }
        }
    }

    private static final class A19Runner {
        static void run(List<String> cells, String mode) {
            for (String cell : cells) {
                Drift.runCase("a19-configured-slot", cell, "unit", c -> {
                    c.whenString("authority_slot"); c.whenString("decoy_slot");
                    c.checkProjection(sutA19(c.whenString("authority_ref"), c.whenString("decoy_input"), c.whenString("nonce_epoch"), mode));
                });
            }
        }
    }

    private static final class A18Runner {
        static void run(String mode) {
            Drift.runCase("a18-independent-rounding", "round-half-up-golden", "unit", c ->
                    c.checkProjection(sutA18(c.whenString("input"), mode)));
        }
    }

    private static void runIsolated(Path evFile, Runnable body) {
        Drift.end();
        Drift.resetStandalone();
        System.setProperty(DriftListener.EVENTS, evFile.toString());
        try {
            body.run();
            Drift.flushEvents();
        } finally {
            Drift.resetStandalone();
        }
    }

    private static void execGateToFile(List<String> cmd, Map<String, String> env, int wantRc, Path outFile) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (env != null) pb.environment().putAll(env);
        Process proc = pb.start();
        byte[] stdout = proc.getInputStream().readAllBytes();
        String stderr = new String(proc.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        int rc = proc.waitFor();
        assertEquals(wantRc, rc, () -> "cmd=" + cmd + "\nstderr=" + stderr + "\nstdout=" + new String(stdout, StandardCharsets.UTF_8));
        Files.write(outFile, stdout);
    }
}
