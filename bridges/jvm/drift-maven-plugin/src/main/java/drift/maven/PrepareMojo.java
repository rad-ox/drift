package drift.maven;

import static java.nio.file.Files.*;
import static drift.maven.Cli.*;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Stream;
import org.apache.maven.model.Plugin;
import org.codehaus.plexus.util.xml.Xpp3Dom;
import org.apache.maven.plugin.*;
import org.apache.maven.plugins.annotations.*;
import org.apache.maven.plugins.annotations.Mojo;

/**
 * Checks and exports the contracts of the area before anything compiles, and passes the
 * bridge its properties through argLine, as coverage agents do, so surefire needs no
 * configuration. Events are kept between builds: a test run again supersedes its earlier
 * event, and a clean build starts over.
 */
@Mojo(name = "prepare", defaultPhase = LifecyclePhase.INITIALIZE, threadSafe = true)
public final class PrepareMojo extends DriftMojo {
    /** Comma-separated changed source paths; when set and events exist, runs drift select and sets drift.select. */
    @Parameter(property = "drift.changed")
    String changed;

    /** Starts a full run with no prior event shards or inventory sidecars. */
    @Parameter(property = "drift.fresh", defaultValue = "false")
    boolean fresh;

    /** Incremental options are incompatible with a fresh full run. */
    @Parameter(property = "drift.base")
    String base;

    @Parameter(property = "drift.select")
    String select;

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        if (skipped("prepare")) {
            return;
        }
        requireArea();
        if (fresh && (set(changed) || set(base) || set(select))) {
            throw execErr("drift.fresh cannot be combined with drift.changed, drift.base,"
                    + " or an explicit drift.select");
        }
        Properties props = project.getProperties();
        props.setProperty("drift.feedback", "false");
        props.remove("drift.auto.state");
        props.remove("drift.auto.list");
        Cli c = cli();
        Path contracts = contracts();
        if (isDirectory(contracts)) {
            List<String> showArgs = new ArrayList<>(List.of("show", contracts.toString(), "--as", "json", "--out",
                    resolved().toString()));
            appendStateDir(showArgs);
            Cli.Result r = c.run(showArgs);
            log(r);
            if (r.status() != 0) throw new MojoFailureException("drift: a contract has findings and cannot be exported; see above");
        } else {
            getLog().warn("drift: " + contracts + " is missing; the gate has no contract to prove");
        }
        if (fresh) removeProofOutput(events());
        Path basedir = project.getBasedir().toPath().toAbsolutePath().normalize();
        GitSnapshot.Snapshot snap = GitSnapshot.capture(basedir, List.of(
                output.toPath(), Path.of(project.getBuild().getDirectory()), basedir.resolve("target")));
        String nonce = UUID.randomUUID().toString().replace("-", "");
        Path selectFile = null;
        String line = "-Ddrift.resolved=" + quoted(resolved()) + " -Ddrift.events=" + quoted(events())
                + " -Ddrift.nonce=" + nonce + (snap != null ? " -Ddrift.snapshot=" + snap.treeOid() : "");
        if (set(changed) && hasEvents() && isDirectory(contracts)) {
            String areaParent = abs(effectiveArea().toAbsolutePath().normalize().getParent());
            List<String> args = new ArrayList<>(List.of("select"));
            boolean fb = !"auto".equals(changed.trim());
            if (!fb) {
                GitSnapshot.SnapshotInfo info = GitSnapshot.trySingleSnapshot(events());
                if (info == null) {
                    List<String> pa = new ArrayList<>(List.of("prove", contracts.toString(), "--events", events().toString(), "--json"));
                    appendStateDir(pa);
                    Cli.Result pr = c.run(pa);
                    info = pr.truncated() ? new GitSnapshot.SnapshotInfo(false, List.of()) : GitSnapshot.parseProveSnapshots(pr.lines());
                }
                List<String> delta = (snap != null && info.complete()) ? GitSnapshot.diffTrees(snap.topLevel(), info.snapshots(), snap.treeOid()) : null;
                if (delta == null) {
                    getLog().warn("drift: drift.changed=auto cannot narrow because prior event shards lack a complete snapshot inventory; running all tests");
                    props.setProperty("drift.auto.state", "incomplete");
                    args = null;
                } else {
                    Path list = output.toPath().resolve("changed.list");
                    try {
                        createDirectories(list.getParent());
                        writeString(list, delta.isEmpty() ? "" : String.join(System.lineSeparator(), delta) + System.lineSeparator());
                    } catch (IOException e) { throw execErr("cannot write " + list, e); }
                    props.setProperty("drift.auto.state", delta.isEmpty() ? "none" : "list");
                    props.setProperty("drift.auto.list", abs(list));
                    args.addAll(set(base) ? List.of(base.trim(), contracts.toString())
                            : delta.isEmpty() ? List.of(contracts.toString(), contracts.toString()) : List.of(contracts.toString()));
                    if (!delta.isEmpty()) args.addAll(List.of("--changed-list", abs(list)));
                }
            } else {
                args.add(contracts.toString());
                for (String p : changed.split(",")) if (!p.isBlank()) args.addAll(List.of("--changed", p.trim()));
            }
            if (args != null) {
                args.addAll(List.of("--events", events().toString(), "--area", areaParent,
                        "--changed-root", (fb ? basedir : snap.topLevel()).toString(), "--json"));
                appendStateDir(args);
                selectFile = select(c, args, fb);
                line += " -Ddrift.select=" + quoted(selectFile);
            }
        }
        writeSessionAndDiagnostics(nonce, snap != null ? snap.treeOid() : null, selectFile);
        String before = props.getProperty("argLine", "");
        if (!before.contains(line)) props.setProperty("argLine", before.isBlank() ? line : before + " " + line);
        getLog().info("drift: tests read " + resolved() + " and write " + events());
    }

    private Path select(Cli cli, List<String> args, boolean feedback) throws MojoExecutionException {
        Path outDir = output.toPath(), file = outDir.resolve("select.json"), tmp;
        try {
            createDirectories(outDir);
            tmp = createTempFile(outDir, ".select-", ".json");
        } catch (IOException e) {
            throw execErr("cannot create temporary selection file in " + outDir, e);
        }
        try {
            Cli.Result r = cli.runToFile(args, tmp);
            int st = r.status();
            if (st != 0 && st != 1) {
                log(r);
                throw execErr("drift select failed with status " + st);
            }
            if (feedback) project.getProperties().setProperty("drift.feedback", Boolean.toString(st == 0));
            move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            return file;
        } catch (IOException e) {
            throw execErr("cannot write " + file, e);
        } finally {
            try { deleteIfExists(tmp); } catch (IOException ignored) {}
        }
    }

    private void removeProofOutput(Path dir) throws MojoExecutionException {
        if (!isDirectory(dir)) return;
        try (Stream<Path> files = list(dir)) {
            for (Path f : files.toList()) {
                String n = f.getFileName().toString();
                if (isRegularFile(f) && (n.endsWith(".jsonl") || n.endsWith(".meta.json"))) deleteIfExists(f);
            }
        } catch (IOException e) { throw execErr("cannot remove prior proof events from " + dir, e); }
        getLog().info("drift: cleared prior event shards and inventories for a fresh full run");
    }

    private void writeSessionAndDiagnostics(String nonce, String snapOid, Path selectFile) throws MojoExecutionException {
        ProcessHandle ph = ProcessHandle.current();
        long startMs = ph.info().startInstant().map(java.time.Instant::toEpochMilli).orElse(-1L);
        StringBuilder sb = new StringBuilder("{\"schema\":\"drift.jvm-session/1\",\"resolved\":\"")
                .append(esc(abs(resolved()))).append("\",\"events\":\"").append(esc(abs(events())))
                .append("\",\"nonce\":\"").append(nonce).append("\",\"maven_pid\":").append(ph.pid())
                .append(",\"maven_start_ms\":").append(startMs);
        if (snapOid != null) sb.append(",\"snapshot\":\"").append(esc(snapOid)).append('"');
        if (selectFile != null) sb.append(",\"select\":\"").append(esc(abs(selectFile))).append('"');
        sb.append("}\n");
        try {
            Path outDir = output.toPath();
            createDirectories(outDir);
            writeString(outDir.resolve("session.json"), sb.toString());
            List<String> shadowed = new ArrayList<>();
            if (project.getBuildPlugins() != null) {
                for (Plugin pl : project.getBuildPlugins()) {
                    String aid = pl.getArtifactId();
                    if (!"maven-surefire-plugin".equals(aid) && !"maven-failsafe-plugin".equals(aid)) continue;
                    List<Object> cfgs = new ArrayList<>();
                    if (pl.getConfiguration() != null) cfgs.add(pl.getConfiguration());
                    if (pl.getExecutions() != null) pl.getExecutions().forEach(e -> { if (e.getConfiguration() != null) cfgs.add(e.getConfiguration()); });
                    for (Object raw : cfgs) {
                        Xpp3Dom al = raw instanceof Xpp3Dom d ? d.getChild("argLine") : null;
                        String v = al == null ? null : al.getValue();
                        if (set(v) && !v.contains("@{argLine}") && !v.contains("${argLine}") && !shadowed.contains(aid)) {
                            shadowed.add(aid);
                            getLog().warn("drift: " + aid + " overrides <argLine> without @{argLine}; using session.json fallback");
                        }
                    }
                }
            }
            Path diag = outDir.resolve("diagnostics.json");
            if (shadowed.isEmpty()) deleteIfExists(diag);
            else {
                String issues = String.join(",", shadowed.stream()
                        .map(a -> "{\"kind\":\"bridge.argline_shadowed\",\"plugin\":\"" + esc(a) + "\"}").toList());
                writeString(diag, "{\"schema\":\"drift.bridge-diagnostics/1\",\"issues\":[" + issues + "]}\n");
            }
        } catch (IOException e) { throw execErr("cannot write session metadata in " + output, e); }
    }

    private static String esc(String s) { return s.replace("\\", "\\\\").replace("\"", "\\\""); }
    private static String quoted(Path p) { String s = p.toAbsolutePath().toString(); return s.contains(" ") ? "\"" + s + "\"" : s; }
}
