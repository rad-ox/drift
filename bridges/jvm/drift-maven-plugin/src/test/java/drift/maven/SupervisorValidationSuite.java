package drift.maven;

import static java.nio.charset.StandardCharsets.UTF_8;
import static drift.maven.MojoValidationSuite.*;
import java.io.IOException;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * In-process validation suite for relay write-failure propagation & process-group teardown,
 * read-only status-dir fail-closed selection, interpreter-only teardown (without /bin/sh or
 * /bin/kill), and real Windows Job Object supervision.
 */
public final class SupervisorValidationSuite {
    private SupervisorValidationSuite() {}

    static void run(Path work, String pluginVersion) throws Exception {
        testRelayWriteErrorsAndTeardown(work.resolve("relay-write"), pluginVersion);
        testStatusSidecarFailureAndFallbackExit2(work.resolve("status-sidecar"), pluginVersion);
        testInterruptPreservesFlagCauseAndKillsTree(work.resolve("interrupt-teardown"));
        testInterruptDuringSignalHelperPreservesTimeoutAndFlag(work.resolve("intr-signal-helper"));
        testInterpreterTeardownWithoutShOrKill(work.resolve("interp-teardown"));
        testWindowsSupervisorLaunchFailClosedAndTeardown(work.resolve("win-sup"));
    }

    /** Sub-JVM entry point for ulimit / read-only status-dir PrepareMojo negative tests. */
    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        String version = args[1];
        String wantNeedle = args.length > 3 ? args[3] : "relay/setup failed";
        PrepareMojo prep = newPrepare(root, version, new RecordingLog());
        prep.cli = args[2];
        prep.changed = "src/main/java/Example.java";
        MojoExecutionException err = expectThrows(MojoExecutionException.class, prep::execute,
                "PrepareMojo must fail closed on supervisor/relay error");
        assertContains(err.getMessage(), wantNeedle, "supervisor failure message");
    }

    private static void testRelayWriteErrorsAndTeardown(Path root, String version) throws Exception {
        Files.createDirectories(root);
        // 1. Direct /dev/full write error with a LIVE stdout-holding child across all three POSIX backends:
        // must fail closed AND terminate the child + drain thread BEFORE fixture cleanup.
        Path devFull = Path.of("/dev/full");
        if (Files.exists(devFull)) {
            for (List<String> off : List.of(List.<String>of(), List.of("setsid"), List.of("setsid", "perl"))) {
                String tag = off.isEmpty() ? "setsid" : String.join("-", off);
                Path pidFile = root.resolve("full-holder-" + tag + ".pid");
                Path emitter = writeHolderScript(root.resolve("emit-holder-" + tag), pidFile,
                        "printf '{\"tests\":[\"%05800d\"]}\\n' 1\nexit 0\n");
                Cli cli = Cli.locate(emitter.toString(), "", new RecordingLog());
                try {
                    MojoExecutionException err = expectThrows(MojoExecutionException.class,
                            () -> cli.exec(List.of("select"), devFull, Duration.ofSeconds(5),
                                    Cli.MAX_OUTPUT_BYTES, Set.copyOf(off)),
                            "writing to /dev/full must fail closed on backend " + tag);
                    assertContains(err.getMessage(), "relay/setup failed", "dev/full error on " + tag);
                    assertPidDead(pidFile, "stdout-holding child must be dead after relay failure (" + tag + ")");
                    assertNoDrainThreads("after /dev/full relay failure (" + tag + ")");
                } finally { killPidFile(pidFile); }
            }
        }

        // 2. Full destination (4096-byte file limit via ulimit -f 8) with a 5862-byte selection
        // must fail PrepareMojo and preserve the prior valid select.json untouched.
        Path proj = root.resolve("full-dest");
        String priorJson = setupSelectProject(proj);
        Path selectFile = proj.resolve("target/drift/select.json");
        Path big5862 = writeStubScript(proj.resolve("select-5862"),
                "#!/bin/sh\n"
                        + "if [ \"$1\" = version ]; then echo 'drift " + version + " (schema 0.3, digest dr2)'; exit 0; fi\n"
                        + "if [ \"$1\" = show ]; then exit 0; fi\n"
                        + "if [ \"$1\" = select ]; then\n"
                        + "  python3 -c 'print(\"{\\\"tests\\\":[\\\"\" + \"a\"*5846 + \"\\\"]}\")'\n"
                        + "  exit 0\n"
                        + "fi\nexit 0\n");

        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String cp = System.getProperty("java.class.path");
        TimedResult sub = runTimed(new ProcessBuilder("/bin/sh", "-c",
                "ulimit -f 8 && exec \"$1\" -XX:TieredStopAtLevel=1 -XX:+UseSerialGC -ea -cp \"$2\" "
                        + "drift.maven.SupervisorValidationSuite \"$3\" \"$4\" \"$5\" 'relay/setup failed'",
                "_", javaBin, cp, proj.toString(), version, big5862.toString()),
                root.resolve("full-dest-sub.log"), 30);
        assertTrue(sub.exitCode == 0, "full-destination sub-JVM failed (rc=" + sub.exitCode + "): " + sub.output);
        assertEquals(priorJson, Files.readString(selectFile, UTF_8),
                "prior valid select.json must remain byte-for-byte unchanged after write failure");
        assertNoTempSelectFiles(proj);
    }

    private static void testStatusSidecarFailureAndFallbackExit2(Path root, String version) throws Exception {
        Path proj = root.resolve("proj");
        Path statusDir = Files.createDirectories(root.resolve("status-tmp"));
        String priorJson = setupSelectProject(proj);
        Path selectFile = proj.resolve("target/drift/select.json");

        // Deterministically block .c sidecar creation by turning "$DRIFT_SUP_RC.c" into a directory
        // (fails with EISDIR even for root, without chmod 0555), then exit 2.
        Path sidecarStub = writeStubScript(proj.resolve("select-sidecar-exit2"),
                "#!/bin/sh\n"
                        + "if [ \"$1\" = version ]; then echo 'drift " + version + " (schema 0.3, digest dr2)'; exit 0; fi\n"
                        + "if [ \"$1\" = show ]; then exit 0; fi\n"
                        + "if [ \"$1\" = select ]; then\n"
                        + "  mkdir -p \"$DRIFT_SUP_RC.c\"\n"
                        + "  exit 2\n"
                        + "fi\nexit 0\n");
        boolean shellActive = hasExec("/usr/bin/setsid", "/bin/setsid")
                && hasExec("/bin/sh") && hasExec("/usr/bin/cat", "/bin/cat");
        String wantErr = shellActive ? "E:status" : "drift select failed with status 2";
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String cp = System.getProperty("java.class.path");
        TimedResult sub = runTimed(new ProcessBuilder(javaBin,
                "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-ea",
                "-Djava.io.tmpdir=" + statusDir, "-cp", cp,
                "drift.maven.SupervisorValidationSuite", proj.toString(), version, sidecarStub.toString(), wantErr),
                root.resolve("sidecar-sub.log"), 30);
        assertTrue(sub.exitCode == 0, "status-sidecar sub-JVM failed (rc=" + sub.exitCode + "): " + sub.output);
        assertEquals(priorJson, Files.readString(selectFile, UTF_8),
                "prior valid select.json must remain byte-for-byte unchanged on exit-2 / sidecar failure");
        assertNoTempSelectFiles(proj);

        // On fallback backend (setsid disabled -> Perl/Python), .c is unused and CLI exit 2 propagates cleanly.
        Cli.Result fb = Cli.locate(sidecarStub.toString(), "", new RecordingLog())
                .exec(List.of("select"), null, Duration.ofSeconds(5), Cli.MAX_OUTPUT_BYTES, Set.of("setsid"));
        assertTrue(fb.status() == 2, "fallback backend must propagate real CLI exit 2, got " + fb.status());
    }

    private static void testInterruptPreservesFlagCauseAndKillsTree(Path root) throws Exception {
        Files.createDirectories(root);
        for (List<String> off : List.of(List.<String>of(), List.of("setsid"), List.of("setsid", "perl"))) {
            String tag = off.isEmpty() ? "setsid" : String.join("-", off);
            Path pidFile = root.resolve("intr-" + tag + ".pid");
            Path holder = writeHolderScript(root.resolve("intr-holder-" + tag), pidFile, "wait \"$c\"\n");
            Cli cli = Cli.locate(holder.toString(), "", new RecordingLog());
            Thread caller = Thread.currentThread();
            Thread poker = new Thread(() -> {
                long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (System.nanoTime() < end && !Files.isRegularFile(pidFile)) {
                    try { Thread.sleep(20); } catch (InterruptedException ignored) { return; }
                }
                caller.interrupt();
            }, "test-interrupter-" + tag);
            poker.setDaemon(true);
            poker.start();
            try {
                MojoExecutionException err = expectThrows(MojoExecutionException.class,
                        () -> cli.exec(List.of("gate"), null, Duration.ofSeconds(10),
                                Cli.MAX_OUTPUT_BYTES, Set.copyOf(off)),
                        "interrupted CLI run must throw MojoExecutionException (" + tag + ")");
                boolean flagSet = Thread.currentThread().isInterrupted();
                Thread.interrupted();
                assertTrue(flagSet, "caller interrupt flag must remain set on return (" + tag + ")");
                assertTrue(err.getCause() instanceof InterruptedException,
                        "exception cause must be InterruptedException (" + tag + "), got " + err.getCause());
                assertPidDead(pidFile, "child must be dead before cleanup on interrupt (" + tag + ")");
                assertNoDrainThreads("after interrupt teardown (" + tag + ")");
            } finally {
                Thread.interrupted();
                poker.join(2_000);
                killPidFile(pidFile);
            }
        }
    }

    private static void testInterruptDuringSignalHelperPreservesTimeoutAndFlag(Path root) throws Exception {
        Files.createDirectories(root);
        Path pidFile = root.resolve("sig-intr.pid");
        Path holder = writeHolderScript(root.resolve("sig-intr-holder"), pidFile, "wait \"$c\"\n");
        Cli cli = Cli.locate(holder.toString(), "", new RecordingLog());
        boolean hit = false;
        for (int attempt = 0; attempt < 6 && !hit; attempt++) {
            Files.deleteIfExists(pidFile);
            Thread caller = Thread.currentThread();
            AtomicBoolean delivered = new AtomicBoolean(), stop = new AtomicBoolean();
            Thread watcher = new Thread(() -> {
                while (!stop.get()) {
                    for (StackTraceElement f : caller.getStackTrace()) {
                        if ("signalGroup".equals(f.getMethodName())) {
                            caller.interrupt();
                            delivered.set(true);
                            return;
                        }
                    }
                    try { Thread.sleep(1); } catch (InterruptedException ignored) { return; }
                }
            }, "test-sig-interrupter");
            watcher.setDaemon(true);
            watcher.start();
            try {
                MojoExecutionException err = expectThrows(MojoExecutionException.class,
                        () -> cli.exec(List.of("gate"), null, Duration.ofMillis(350),
                                Cli.MAX_OUTPUT_BYTES, Set.of("setsid", "perl")),
                        "timed-out Python run interrupted during signalGroup must throw timeout");
                stop.set(true);
                boolean flagSet = Thread.currentThread().isInterrupted();
                Thread.interrupted();
                assertContains(err.getMessage(), "did not finish in", "primary exception must stay timeout");
                assertTrue(err.getSuppressed().length == 0,
                        "no spurious cleanup error may be suppressed: " + Arrays.toString(err.getSuppressed()));
                assertPidDead(pidFile, "holder must be dead before cleanup after signalGroup interrupt");
                assertNoDrainThreads("after signalGroup interrupt");
                if (delivered.get()) {
                    assertTrue(flagSet, "caller interrupt flag must be true when interrupted during signalGroup");
                    hit = true;
                }
            } finally {
                stop.set(true);
                Thread.interrupted();
                watcher.join(2_000);
                killPidFile(pidFile);
            }
        }
        assertTrue(hit, "test must deliver at least one interrupt while caller is inside signalGroup");
    }

    private static boolean hasExec(String... paths) {
        for (String s : paths) {
            Path p = Path.of(s);
            if (Files.isRegularFile(p) && Files.isExecutable(p)) return true;
        }
        return false;
    }

    private static void testInterpreterTeardownWithoutShOrKill(Path root) throws Exception {
        Files.createDirectories(root);
        for (List<String> off : List.of(List.of("setsid", "sh", "kill"), List.of("setsid", "perl", "sh", "kill"))) {
            String tag = String.join("-", off);
            Path pidFile = root.resolve("interp-" + tag + ".pid");
            Path detached = writeHolderScript(root.resolve("interp-" + tag), pidFile, "exit 0\n");
            Cli cli = Cli.locate(detached.toString(), "", new RecordingLog());
            try {
                long t0 = System.nanoTime();
                MojoExecutionException err = expectThrows(MojoExecutionException.class,
                        () -> cli.exec(List.of("gate"), null, Duration.ofMillis(400),
                                Cli.MAX_OUTPUT_BYTES, Set.copyOf(off)),
                        "interpreter fallback without sh/kill must time out (" + tag + ")");
                long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
                assertContains(err.getMessage(), "did not finish in", "interpreter timeout " + tag);
                assertTrue(elapsedMs < 2_000L, "interpreter teardown (" + tag + ") took too long: " + elapsedMs + " ms");
                assertPidDead(pidFile, "child must be terminated via interpreter without sh/kill (" + tag + ")");
                assertNoDrainThreads("after interpreter teardown (" + tag + ")");
            } finally { killPidFile(pidFile); }
        }
    }

    private static Path writeHolderScript(Path script, Path pidFile, String tail) throws IOException {
        Path tmp = Path.of(pidFile + ".tmp");
        return writeStubScript(script, "#!/bin/sh\nsleep 30 &\nc=$!\nprintf '%s\\n' \"$c\" >'"
                + tmp + "'\nmv '" + tmp + "' '" + pidFile + "'\n" + tail);
    }

    private static void assertPidDead(Path pidFile, String msg) throws IOException {
        assertTrue(Files.isRegularFile(pidFile), "holder script must record pid: " + msg);
        long pid = Long.parseLong(Files.readString(pidFile, UTF_8).trim());
        assertTrue(!ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false), msg + " (pid " + pid + ")");
    }

    private static void killPidFile(Path pidFile) throws IOException {
        if (Files.isRegularFile(pidFile)) {
            String raw = Files.readString(pidFile, UTF_8).trim();
            if (!raw.isEmpty()) ProcessHandle.of(Long.parseLong(raw)).ifPresent(ProcessHandle::destroyForcibly);
        }
    }

    private static void testWindowsSupervisorLaunchFailClosedAndTeardown(Path root) throws Exception {
        List<String> psCmd = Cli.windowsSupervisorCommand("powershell.exe");
        assertTrue(psCmd.size() == 5 && "-Command".equals(psCmd.get(3)),
                "Windows supervisor command must pass zero tokens after -Command");
        assertTrue(!psCmd.get(4).contains("DRIFT_SUP_JOB_TARGET"),
                "production Windows supervisor must never read DRIFT_SUP_JOB_TARGET");

        String psExe = findWindowsPowerShell();
        if (psExe == null) return;

        boolean wsl = !System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
        Path winTmpBase = wsl && Files.isWritable(Path.of("/mnt/c/Windows/Temp"))
                ? Path.of("/mnt/c/Windows/Temp") : root;
        Path dir = Files.createTempDirectory(winTmpBase, "drift-win-sup-");
        try {
            // 1. Real Windows launch with ambient DRIFT_SUP_JOB_TARGET=1: must ignore ambient var & succeed!
            Path rc1 = dir.resolve("rc1.txt");
            ProcessBuilder pb1 = new ProcessBuilder(Cli.windowsSupervisorCommand(psExe));
            putWinEnv(pb1.environment(), wsl, toWinPath(wsl, rc1, dir.resolve("wp1.log")),
                    "C:\\Windows\\System32\\where.exe", List.of("where.exe"));
            pb1.environment().put("DRIFT_SUP_JOB_TARGET", "1");
            if (wsl) pb1.environment().put("WSLENV", pb1.environment().get("WSLENV") + ":DRIFT_SUP_JOB_TARGET");
            TimedResult r1 = runTimed(pb1, dir.resolve("out1.log"), 30);
            assertTrue(r1.exitCode == 0, "where.exe launch with ambient DRIFT_SUP_JOB_TARGET=1 failed: " + r1.output);
            assertTrue(r1.output.toLowerCase(Locale.ROOT).contains("where.exe"), "where.exe output missing: " + r1.output);
            assertEquals("OK:0", Files.readString(rc1, UTF_8).trim(), "where.exe rc marker");

            // 2. Path with spaces + non-zero exit-status propagation (exit 7)
            Path spDir = Files.createDirectories(dir.resolve("dir with spaces"));
            Path bat = spDir.resolve("my cli.cmd");
            Files.writeString(bat, "@echo off\r\necho hello %~1\r\nexit /b 7\r\n", UTF_8);
            Path rc2 = dir.resolve("rc2.txt");
            ProcessBuilder pb2 = new ProcessBuilder(Cli.windowsSupervisorCommand(psExe));
            putWinEnv(pb2.environment(), wsl, toWinPath(wsl, rc2, dir.resolve("wp2.log")),
                    toWinPath(wsl, bat, dir.resolve("wp2b.log")), List.of("two words"));
            TimedResult r2 = runTimed(pb2, dir.resolve("out2.log"), 30);
            assertTrue(r2.exitCode == 7, "spaced Windows launch exit != 7: " + r2.output);
            assertContains(r2.output, "hello two words", "spaced Windows launch stdout");
            assertEquals("OK:7", Files.readString(rc2, UTF_8).trim(), "spaced Windows rc marker");

            // 3. Test-only failed Job Object assignment (inject invalid handle ONLY in test copy of script) -> NO spawn
            Path marker = spDir.resolve("must-not-spawn.txt");
            Path batM = spDir.resolve("spawn marker.cmd");
            Files.writeString(batM, "@echo spawned > \"" + toWinPath(wsl, marker, dir.resolve("wp3m.log")) + "\"\r\nexit /b 0\r\n", UTF_8);
            Path rc3 = dir.resolve("rc3.txt");
            String prodScript = Cli.windowsSupervisorCommand(psExe).get(4);
            assertTrue(prodScript.contains("AssignProcessToJobObject(j,GetCurrentProcess())"),
                    "production script must assign GetCurrentProcess()");
            String injectedScript = prodScript.replace("AssignProcessToJobObject(j,GetCurrentProcess())",
                    "AssignProcessToJobObject(j,new IntPtr(1))");
            ProcessBuilder pb3 = new ProcessBuilder(psExe, "-NoProfile", "-NonInteractive", "-Command", injectedScript);
            putWinEnv(pb3.environment(), wsl, toWinPath(wsl, rc3, dir.resolve("wp3.log")),
                    toWinPath(wsl, batM, dir.resolve("wp3b.log")), List.of());
            TimedResult r3 = runTimed(pb3, dir.resolve("out3.log"), 30);
            assertTrue(r3.exitCode != 0, "failed Job Object assignment must fail");
            assertTrue(!Files.exists(marker), "failed Job Object assignment must NEVER spawn child");
            assertContains(Files.readString(rc3, UTF_8), "AssignProcessToJobObject:", "Win32 job error marker");

            // 4. Windows timeout teardown: killing supervisor terminates detached grandchild via Job Object
            Path pidFile = dir.resolve("win-child.pid");
            Path rc4 = dir.resolve("rc4.txt");
            Path holder = dir.resolve("holder.cmd");
            Files.writeString(holder, "@echo off\r\npowershell -NoProfile -NonInteractive -Command \""
                    + "$c=[System.Diagnostics.Process]::Start('ping.exe','-n 30 127.0.0.1');"
                    + "[IO.File]::WriteAllText('" + toWinPath(wsl, pidFile, dir.resolve("wp4p.log")) + "',$c.Id)\"\r\nexit /b 0\r\n", UTF_8);
            ProcessBuilder pb4 = new ProcessBuilder(Cli.windowsSupervisorCommand(psExe))
                    .redirectErrorStream(true).redirectOutput(dir.resolve("out4.log").toFile());
            putWinEnv(pb4.environment(), wsl, toWinPath(wsl, rc4, dir.resolve("wp4.log")),
                    toWinPath(wsl, holder, dir.resolve("wp4h.log")), List.of());
            Process p4 = pb4.start();
            try {
                long waitEnd = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
                while (System.nanoTime() < waitEnd && (!Files.isRegularFile(pidFile) || Files.size(pidFile) == 0)) {
                    Thread.sleep(50);
                }
                assertTrue(Files.isRegularFile(pidFile), "Windows holder must record child PID");
                String childPid = Files.readString(pidFile, UTF_8).trim();
                assertTrue(p4.isAlive(), "Windows supervisor must stay alive while detached child holds stdout");
                p4.destroyForcibly();
                assertTrue(p4.waitFor(5, TimeUnit.SECONDS), "Windows supervisor must terminate");
                TimedResult chk = runTimed(new ProcessBuilder(psExe, "-NoProfile", "-NonInteractive", "-Command",
                        "if(Get-Process -Id " + childPid + " -ErrorAction SilentlyContinue){exit 1}else{exit 0}"),
                        dir.resolve("chk4.log"), 15);
                assertTrue(chk.exitCode == 0, "Windows Job Object must terminate detached child PID " + childPid);
            } finally {
                if (p4.isAlive()) p4.destroyForcibly();
            }
        } finally {
            try (Stream<Path> walk = Files.walk(dir)) {
                for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            } catch (IOException ignored) {}
        }
    }

    private record TimedResult(int exitCode, String output) {}

    private static TimedResult runTimed(ProcessBuilder pb, Path logFile, int timeoutSec) throws Exception {
        pb.redirectErrorStream(true).redirectOutput(logFile.toFile());
        Process p = pb.start();
        if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            p.waitFor(5, TimeUnit.SECONDS);
            String partial = Files.isRegularFile(logFile) ? Files.readString(logFile, UTF_8) : "";
            assertTrue(false, "subprocess timed out after " + timeoutSec + "s: " + partial);
        }
        String out = Files.isRegularFile(logFile) ? new String(Files.readAllBytes(logFile), UTF_8) : "";
        return new TimedResult(p.exitValue(), out);
    }

    private static String setupSelectProject(Path proj) throws IOException {
        Files.createDirectories(proj.resolve(".drift/contracts"));
        Files.writeString(proj.resolve(".drift/config.toml"),
                "drift = \"0.3\"\nkind = \"config\"\n[area]\nowner = \"t\"\n", UTF_8);
        Files.createDirectories(proj.resolve("target/drift/events"));
        Files.writeString(proj.resolve("target/drift/events/run-1.jsonl"),
                "{\"contract\":\"item-get\",\"cases\":[\"found\"],\"outcome\":\"passed\"}\n", UTF_8);
        String priorJson = "{\"tests\":[\"com.example.Prior#keep\"]}\n";
        Files.writeString(proj.resolve("target/drift/select.json"), priorJson, UTF_8);
        return priorJson;
    }

    private static void assertNoTempSelectFiles(Path proj) throws IOException {
        try (Stream<Path> s = Files.list(proj.resolve("target/drift"))) {
            long stray = s.filter(p -> p.getFileName().toString().startsWith(".select-")).count();
            assertTrue(stray == 0L, "failed select must clean up temporary .select-* files");
        }
    }

    private static void assertNoDrainThreads(String when) {
        long drains = Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.isAlive() && "drift-cli-drain".equals(t.getName())).count();
        assertTrue(drains == 0L, "expected zero live drift-cli-drain threads " + when + ", found " + drains);
    }

    private static String findWindowsPowerShell() {
        for (String c : List.of("/mnt/c/WINDOWS/System32/WindowsPowerShell/v1.0/powershell.exe",
                System.getenv("SystemRoot") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")) {
            if (c != null && !c.startsWith("null") && Files.isRegularFile(Path.of(c)) && Files.isExecutable(Path.of(c))) return c;
        }
        return null;
    }

    private static String toWinPath(boolean wsl, Path p, Path logFile) throws Exception {
        if (!wsl) return p.toAbsolutePath().toString();
        TimedResult r = runTimed(new ProcessBuilder("wslpath", "-w", p.toAbsolutePath().toString()), logFile, 10);
        if (r.exitCode != 0) throw new IOException("wslpath failed for " + p + ": " + r.output);
        return r.output.trim();
    }

    private static void putWinEnv(Map<String, String> env, boolean wsl, String rc, String exe, List<String> args) {
        Cli.putWindowsSupervisorEnv(env, rc, exe, args);
        if (wsl) {
            List<String> keys = new ArrayList<>(List.of("DRIFT_SUP_RC", "DRIFT_SUP_EXE", "DRIFT_SUP_ARGC"));
            for (int i = 0; i < args.size(); i++) keys.add("DRIFT_SUP_ARG_" + i);
            env.put("WSLENV", String.join(":", keys));
        }
    }
}
