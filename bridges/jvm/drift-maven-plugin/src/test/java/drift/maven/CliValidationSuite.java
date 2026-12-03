package drift.maven;

import static drift.maven.MojoValidationSuite.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * In-process validation suite for {@link Cli} location, symlink traversal, SemVer/schema checks,
 * supervised process-tree teardown (setsid, perl, python3, and fail-closed), bounded capture,
 * and complete select.json streaming.
 */
final class CliValidationSuite {
    private CliValidationSuite() {}

    static void run(Path work, String pluginVersion) throws Exception {
        testCliLocateVersionAndBuildChecks(work.resolve("cli-checks"), pluginVersion);
        testCliRunSupervisionTimeoutAndFallbacks(work.resolve("cli-run"));
        testPrepareSelectionStreamingAndPostReturnImmutability(work.resolve("select-stream"), pluginVersion);
    }

    private static void testCliLocateVersionAndBuildChecks(Path root, String version) throws Exception {
        Files.createDirectories(root);
        MojoExecutionException nonExec = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(root.resolve("missing-drift").toString(), "", new RecordingLog()),
                "non-executable drift.cli must fail");
        assertContains(nonExec.getMessage(), "is not an executable file", "non-executable cli");

        Path emptyBin = root.resolve("empty-bin");
        Files.createDirectories(emptyBin);
        MojoExecutionException missingPath = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(null, emptyBin.toString(), new RecordingLog()),
                "missing drift on PATH must emit actionable remediation");
        assertContains(missingPath.getMessage(), "<cli>", "missing cli remediation <cli>");
        assertContains(missingPath.getMessage(), "-Ddrift.cli", "missing cli remediation -Ddrift.cli");
        assertContains(missingPath.getMessage(), "install.sh", "missing cli remediation install.sh");
        assertContains(missingPath.getMessage(), "PATH", "missing cli remediation PATH");
        assertTrue(!missingPath.getMessage().contains("drift-cli"),
                "missing cli message must not reference removed drift-cli artifact");

        // Bare filename in working directory must execute directly without searching PATH.
        Path bareScript = Files.createTempFile(Path.of("").toAbsolutePath(), ".drift-bare-cli-", ".sh");
        try {
            writeStubScript(bareScript, "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
            Cli bareCli = Cli.locate(bareScript.getFileName().toString(), "", new RecordingLog());
            assertTrue(bareCli.path.isAbsolute(), "located bare CLI must be absolute");
            Cli.Result bareRun = bareCli.run(List.of("version"));
            assertTrue(bareRun.status() == 0 && !bareRun.lines().isEmpty(),
                    "bare configured filename in CWD must execute directly");
            assertContains(bareRun.lines().get(0), "drift " + version, "bare cli output");
        } finally {
            Files.deleteIfExists(bareScript);
        }

        // Symlink traversal: current -> versions/v1, executable at versions/bin/drift (no root bin/drift).
        Path symRoot = root.resolve("sym-test");
        Files.createDirectories(symRoot.resolve("versions/v1"));
        Files.createDirectories(symRoot.resolve("versions/bin"));
        writeStubScript(symRoot.resolve("versions/bin/drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
        Files.createSymbolicLink(symRoot.resolve("current"), Path.of("versions/v1"));
        Cli symConfigured = Cli.locate(symRoot.resolve("current/../bin/drift").toString(), "", new RecordingLog());
        symConfigured.requireVersion(version, "", new RecordingLog());
        Cli symFromPath = Cli.locate(null, symRoot.resolve("current/../bin").toString(), new RecordingLog());
        symFromPath.requireVersion(version, "", new RecordingLog());

        // POSIX PATH directory with literal leading/trailing spaces must be preserved and executed.
        Path spacedBin = root.resolve(" dir with spaces ");
        Files.createDirectories(spacedBin);
        Path spacedDrift = writeStubScript(spacedBin.resolve("drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
        Cli fromSpacedPath = Cli.locate(null, spacedBin.toString(), new RecordingLog());
        assertEquals(spacedDrift.toAbsolutePath().toString(), fromSpacedPath.path.toString(),
                "PATH lookup must preserve literal spaces in directory names");
        assertTrue(fromSpacedPath.run(List.of("version")).status() == 0,
                "CLI resolved from spaced PATH directory must execute");
        // Verify Perl backend preserves spaced executable path even with zero arguments.
        Cli.Result perlSpaced = fromSpacedPath.exec(List.of(), null, Duration.ofSeconds(5),
                Cli.MAX_OUTPUT_BYTES, Set.of("setsid"));
        assertTrue(perlSpaced.status() == 0 && !perlSpaced.lines().isEmpty(),
                "Perl fallback must execute spaced path with zero arguments");

        Path pathBin = root.resolve("path-bin");
        Files.createDirectories(pathBin);
        Path onPath = writeStubScript(pathBin.resolve("drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
        Cli locatedFromPath = Cli.locate(null, pathBin.toString(), new RecordingLog());
        assertEquals(onPath.toAbsolutePath().toString(), locatedFromPath.path.toString(),
                "PATH lookup must resolve drift");

        Path explicitBin = writeStubScript(root.resolve("explicit-drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
        Cli locatedExplicit = Cli.locate(explicitBin.toString(), pathBin.toString(), new RecordingLog());
        assertEquals(explicitBin.toAbsolutePath().toString(), locatedExplicit.path.toString(),
                "explicit <cli> must take precedence over PATH");

        int[] sv = Cli.parseSemver(version);
        assertTrue(sv != null, "plugin version must parse as SemVer: " + version);
        int major = sv[0], minor = sv[1], patch = sv[2];
        String sameMinorLow = major + "." + minor + "." + (patch == 0 ? 2 : 0);
        String sameMinorHigh = major + "." + minor + "." + (patch + 8);
        String sameMinorPreMeta = major + "." + minor + "." + (patch + 3) + "-rc.1+001";
        String nextMinor = major + "." + (minor + 1) + ".0";
        String expectedWindow = major + "." + minor + ".x";

        assertTrue(Cli.parseSemver(major + "." + minor + "." + patch + "-rc.01") == null,
                "numeric prerelease identifier with leading zero must be rejected");
        assertTrue(Cli.parseSemver(major + "." + minor + "." + patch + "-01a+001") != null,
                "alphanumeric prerelease and leading-zero build metadata must be accepted");

        for (String compatVer : List.of(sameMinorLow, sameMinorHigh, sameMinorPreMeta)) {
            Path stub = writeStubScript(root.resolve("compat-" + compatVer),
                    "#!/bin/sh\necho 'drift " + compatVer + " (schema 0.3, digest dr2)'\n");
            RecordingLog warnLog = new RecordingLog();
            Cli.locate(stub.toString(), "", new RecordingLog()).requireVersion(version, "", warnLog);
            assertTrue(warnLog.warns.stream().anyMatch(s -> s.contains(expectedWindow)),
                    "patch-divergent CLI " + compatVer + " should warn within compatibility window");
        }

        if (minor > 0) {
            String prevMinor = major + "." + (minor - 1) + ".9";
            Path prevStub = writeStubScript(root.resolve("prev-minor-drift"),
                    "#!/bin/sh\necho 'drift " + prevMinor + " (schema 0.3, digest dr2)'\n");
            MojoExecutionException prevErr = expectThrows(MojoExecutionException.class,
                    () -> Cli.locate(prevStub.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                    "lower minor CLI version must be refused");
            assertContains(prevErr.getMessage(), "is drift " + prevMinor + ", the plugin is " + version, "lower minor mismatch");
            assertContains(prevErr.getMessage(), expectedWindow, "lower minor compatibility window");
        }

        Path nextStub = writeStubScript(root.resolve("next-minor-drift"),
                "#!/bin/sh\necho 'drift " + nextMinor + " (schema 0.3, digest dr2)'\n");
        MojoExecutionException nextErr = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(nextStub.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                "higher minor CLI version must be refused");
        assertContains(nextErr.getMessage(), "is drift " + nextMinor + ", the plugin is " + version, "higher minor mismatch");
        assertContains(nextErr.getMessage(), expectedWindow, "higher minor compatibility window");

        Path wrongVer = writeStubScript(root.resolve("old-drift"),
                "#!/bin/sh\necho 'drift 9.9.9 (schema 0.3, digest dr2)'\n");
        MojoExecutionException verErr = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(wrongVer.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                "mismatched CLI major version must be refused");
        assertContains(verErr.getMessage(), "is drift 9.9.9, the plugin is " + version, "version mismatch");

        Path noSchema = writeStubScript(root.resolve("no-schema-drift"), "#!/bin/sh\necho 'drift " + version + "'\n");
        MojoExecutionException noSchemaErr = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(noSchema.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                "non-drift binary without protocol schema must be refused");
        assertContains(noSchemaErr.getMessage(), "does not report a drift protocol schema", "missing schema");

        for (String badVer : List.of("0.012.1", version + "-rc.01", "notsemver")) {
            Path badStub = writeStubScript(root.resolve("bad-semver-" + badVer),
                    "#!/bin/sh\necho 'drift " + badVer + " (schema 0.3, digest dr2)'\n");
            MojoExecutionException err = expectThrows(MojoExecutionException.class,
                    () -> Cli.locate(badStub.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                    "invalid SemVer " + badVer + " must be refused");
            assertContains(err.getMessage(), "does not report a drift version", "invalid semver " + badVer);
        }

        Path badSchema = writeStubScript(root.resolve("bad-schema-drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.4, digest dr2)'\n");
        MojoExecutionException schemaErr = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(badSchema.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                "incompatible schema version must be refused");
        assertContains(schemaErr.getMessage(), "requires schema 0.3", "schema mismatch");

        Path brokenVer = writeStubScript(root.resolve("broken-drift"), "#!/bin/sh\necho 'not-a-version'\n");
        MojoExecutionException brokenErr = expectThrows(MojoExecutionException.class,
                () -> Cli.locate(brokenVer.toString(), "", new RecordingLog()).requireVersion(version, "b1", new RecordingLog()),
                "unparseable version output must be refused");
        assertContains(brokenErr.getMessage(), "does not report a drift version", "broken version");

        Path otherBuild = writeStubScript(root.resolve("other-build-drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2, build other)'\n");
        RecordingLog buildWarnLog = new RecordingLog();
        Cli.locate(otherBuild.toString(), "", new RecordingLog()).requireVersion(version, "plugin-rev", buildWarnLog);
        assertTrue(buildWarnLog.warns.stream().anyMatch(s -> s.contains("is build other, the plugin is build plugin-rev")),
                "different build must emit warning without failing");

        Path noBuild = writeStubScript(root.resolve("no-build-drift"),
                "#!/bin/sh\necho 'drift " + version + " (schema 0.3, digest dr2)'\n");
        RecordingLog cleanBuildLog = new RecordingLog();
        Cli.locate(noBuild.toString(), "", new RecordingLog()).requireVersion(version, "plugin-rev", cleanBuildLog);
        assertTrue(cleanBuildLog.warns.stream().noneMatch(s -> s.contains("the plugin is build")),
                "CLI without build tag must not emit build mismatch warning");
    }

    private static void testCliRunSupervisionTimeoutAndFallbacks(Path root) throws Exception {
        Files.createDirectories(root);

        // Prompt launcher exit without intervening mv or sleep: must NEVER return 0 while holder lives.
        Path promptHolder = writeStubScript(root.resolve("prompt-holder"), "#!/bin/sh\nsleep 2 &\nexit 0\n");
        Cli promptCli = Cli.locate(promptHolder.toString(), "", new RecordingLog());
        for (int i = 0; i < 12; i++) {
            int runIdx = i;
            MojoExecutionException err = expectThrows(MojoExecutionException.class,
                    () -> promptCli.exec(List.of("gate"), null, Duration.ofMillis(200), Cli.MAX_OUTPUT_BYTES, Set.of()),
                    "prompt launcher exit with 2s stdout holder must time out on run " + runIdx);
            assertContains(err.getMessage(), "did not finish in", "prompt holder timeout #" + runIdx);
        }
        assertNoDrainThreadAlive("after 12 prompt-holder timeouts");

        // Verify teardown on default (setsid), Perl fallback (no setsid), and Python3 fallback (no setsid/perl).
        for (List<String> off : List.of(List.<String>of(), List.of("setsid"), List.of("setsid", "perl"))) {
            String tag = off.isEmpty() ? "setsid" : String.join("-", off);
            Path pidFile = root.resolve("detached-" + tag + ".pid");
            Path pidTmp = root.resolve("detached-" + tag + ".pid.tmp");
            Path detached = writeStubScript(root.resolve("detached-" + tag),
                    "#!/bin/sh\nsleep 30 &\nchild=$!\nprintf '%s\\n' \"$child\" > '"
                            + pidTmp + "'\nmv '" + pidTmp + "' '" + pidFile + "'\nexit 0\n");
            Cli detachedCli = Cli.locate(detached.toString(), "", new RecordingLog());
            try {
                long t0 = System.nanoTime();
                MojoExecutionException err = expectThrows(MojoExecutionException.class,
                        () -> detachedCli.exec(List.of("gate"), null, Duration.ofMillis(400),
                                Cli.MAX_OUTPUT_BYTES, Set.copyOf(off)),
                        "detached stdout holder must time out on backend " + tag);
                long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
                assertContains(err.getMessage(), "did not finish in", "detached timeout " + tag);
                assertTrue(elapsedMs < 2_000L, "detached timeout (" + tag + ") took too long: " + elapsedMs + " ms");
                assertTrue(Files.isRegularFile(pidFile), "detached script must record child pid (" + tag + ")");
                long childPid = Long.parseLong(Files.readString(pidFile, StandardCharsets.UTF_8).trim());
                boolean alive = ProcessHandle.of(childPid).map(ProcessHandle::isAlive).orElse(false);
                assertTrue(!alive, "detached child " + childPid + " must be dead before fixture cleanup (" + tag + ")");
                assertNoDrainThreadAlive("after detached timeout (" + tag + ")");
            } finally {
                if (Files.isRegularFile(pidFile)) {
                    String raw = Files.readString(pidFile, StandardCharsets.UTF_8).trim();
                    if (!raw.isEmpty()) ProcessHandle.of(Long.parseLong(raw)).ifPresent(ProcessHandle::destroyForcibly);
                }
            }
        }

        // Unavailable supervision helpers must fail closed with remediation BEFORE spawning.
        Path spawnMarker = root.resolve("must-not-spawn.marker");
        Path markerScript = writeStubScript(root.resolve("marker-drift"),
                "#!/bin/sh\ntouch '" + spawnMarker + "'\nexit 0\n");
        Cli markerCli = Cli.locate(markerScript.toString(), "", new RecordingLog());
        MojoExecutionException noSup = expectThrows(MojoExecutionException.class,
                () -> markerCli.exec(List.of("gate"), null, Duration.ofSeconds(1),
                        Cli.MAX_OUTPUT_BYTES, Set.of("setsid", "perl", "python3")),
                "missing all supervision helpers must fail closed before spawning");
        assertContains(noSup.getMessage(), "cannot supervise drift process tree", "missing supervisor error");
        assertTrue(!Files.exists(spawnMarker), "child must NEVER be spawned when supervision helper is unavailable");

        Path noisy = writeStubScript(root.resolve("noisy-drift"),
                "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 120 ]; do\n"
                        + "  echo '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n"
                        + "  i=$((i + 1))\ndone\n");
        Cli.Result capped = Cli.locate(noisy.toString(), "", new RecordingLog())
                .exec(List.of(), null, Duration.ofSeconds(5), 512, Set.of());
        assertTrue(capped.status() == 0 && capped.truncated(), "noisy run must exit 0 and flag truncated=true");
        int capturedChars = capped.lines().stream().mapToInt(String::length).sum();
        assertTrue(capturedChars > 0 && capturedChars <= 512,
                "captured output must be bounded to <= 512 bytes, got " + capturedChars);
    }

    private static void testPrepareSelectionStreamingAndPostReturnImmutability(Path root, String version) throws Exception {
        // 1. Finite worker inheriting stdout (not stderr) finishes JSON AFTER launcher exits.
        Path finiteRoot = root.resolve("finite-worker");
        Files.createDirectories(finiteRoot.resolve(".drift/contracts"));
        Files.writeString(finiteRoot.resolve(".drift/config.toml"),
                "drift = \"0.3\"\nkind = \"config\"\n[area]\nowner = \"t\"\n", StandardCharsets.UTF_8);
        Files.createDirectories(finiteRoot.resolve("target/drift/events"));
        Files.writeString(finiteRoot.resolve("target/drift/events/run-1.jsonl"),
                "{\"contract\":\"item-get\",\"cases\":[\"found\"],\"outcome\":\"passed\"}\n", StandardCharsets.UTF_8);
        Path finiteDrift = writeStubScript(finiteRoot.resolve("finite-select-drift"),
                "#!/bin/sh\n"
                        + "if [ \"$1\" = version ]; then echo 'drift " + version + " (schema 0.3, digest dr2)'; exit 0; fi\n"
                        + "if [ \"$1\" = show ]; then exit 0; fi\n"
                        + "if [ \"$1\" = select ]; then\n"
                        + "  printf '{\"tests\":['\n"
                        + "  (exec 2>/dev/null; sleep 0.12; printf '\"com.example.Suite#ok\"]}') &\n"
                        + "  exit 0\n"
                        + "fi\nexit 0\n");
        PrepareMojo finitePrep = newPrepare(finiteRoot, version, new RecordingLog());
        finitePrep.cli = finiteDrift.toString();
        finitePrep.changed = "src/main/java/Example.java";
        finitePrep.execute();

        Path finiteSelect = finiteRoot.resolve("target/drift/select.json");
        byte[] immediate = Files.readAllBytes(finiteSelect);
        assertEquals("{\"tests\":[\"com.example.Suite#ok\"]}", new String(immediate, StandardCharsets.UTF_8),
                "select.json must be complete and immediately parseable on prepare return");
        Thread.sleep(250);
        byte[] later = Files.readAllBytes(finiteSelect);
        assertTrue(Arrays.equals(immediate, later), "select.json must receive zero post-return writes");

        // 2. Over-cap (> 4.5 MiB / 60,000 test IDs) select.json streams completely without truncation.
        Path bigRoot = root.resolve("over-cap");
        Files.createDirectories(bigRoot.resolve(".drift/contracts"));
        Files.writeString(bigRoot.resolve(".drift/config.toml"),
                "drift = \"0.3\"\nkind = \"config\"\n[area]\nowner = \"t\"\n", StandardCharsets.UTF_8);
        Files.createDirectories(bigRoot.resolve("target/drift/events"));
        Files.writeString(bigRoot.resolve("target/drift/events/run-1.jsonl"),
                "{\"contract\":\"item-get\",\"cases\":[\"found\"],\"outcome\":\"passed\"}\n", StandardCharsets.UTF_8);
        Path bigSelect = writeStubScript(bigRoot.resolve("big-select-drift"),
                "#!/bin/sh\n"
                        + "if [ \"$1\" = version ]; then echo 'drift " + version + " (schema 0.3, digest dr2)'; exit 0; fi\n"
                        + "if [ \"$1\" = show ]; then exit 0; fi\n"
                        + "if [ \"$1\" = select ]; then\n"
                        + "  python3 -c 'import json; print(json.dumps({\"tests\": [f\"com.example.SuiteTest#case_{i:06d}_long_identifier_for_overcap_check\" for i in range(60000)]}))'\n"
                        + "  exit 0\n"
                        + "fi\nexit 0\n");
        PrepareMojo bigPrep = newPrepare(bigRoot, version, new RecordingLog());
        bigPrep.cli = bigSelect.toString();
        bigPrep.changed = "src/main/java/Example.java";
        bigPrep.execute();

        Path selectFile = bigRoot.resolve("target/drift/select.json");
        assertTrue(Files.size(selectFile) > Cli.MAX_OUTPUT_BYTES,
                "over-cap select.json must exceed 4 MiB without truncation");
        Process check = new ProcessBuilder("python3", "-c",
                "import json, sys; d = json.load(open(sys.argv[1])); "
                        + "assert len(d['tests']) == 60000 and d['tests'][0].endswith('case_000000_long_identifier_for_overcap_check') "
                        + "and d['tests'][-1].endswith('case_059999_long_identifier_for_overcap_check')",
                selectFile.toString()).inheritIO().start();
        assertTrue(check.waitFor() == 0, "over-cap select.json must parse as valid JSON with all 60,000 test IDs");
    }

    private static void assertNoDrainThreadAlive(String when) {
        long aliveDrains = Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.isAlive() && "drift-cli-drain".equals(t.getName()))
                .count();
        assertTrue(aliveDrains == 0L, "expected zero live drift-cli-drain threads " + when + ", found " + aliveDrains);
    }
}
