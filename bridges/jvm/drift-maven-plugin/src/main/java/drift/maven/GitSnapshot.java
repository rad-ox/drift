package drift.maven;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.Files.*;
import static drift.maven.Cli.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.*;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * Captures a Git tree snapshot of the working tree using a temporary copy of the index
 * so the user's index is never modified, and computes path deltas across snapshots.
 */
final class GitSnapshot {
    private static final Pattern SNAPSHOTS_BLOCK = Pattern.compile("\"snapshots\"\\s*:\\s*\\[(.*?)]", Pattern.DOTALL);
    private static final Pattern HEX_OID = Pattern.compile("\"([0-9a-f]{40}|[0-9a-f]{64})\"");
    private static final Pattern SNAP_FIELD = Pattern.compile("\"snapshot\"\\s*:\\s*\"([0-9a-f]{40}|[0-9a-f]{64})\"");
    private static final Pattern COMPLETE_TRUE = Pattern.compile("\"snapshots_complete\"\\s*:\\s*true\\b");

    record Snapshot(Path topLevel, String treeOid) {}
    record SnapshotInfo(boolean complete, List<String> snapshots) {}

    private GitSnapshot() {}

    static Snapshot capture(Path basedir, List<Path> excludedDirs) throws MojoExecutionException {
        Path base = basedir.toAbsolutePath().normalize();
        RunResult rev = git(base, List.of("rev-parse", "--show-toplevel", "--git-dir"));
        if (rev.status != 0 || rev.stdout.isBlank()) return null;
        String[] rl = rev.stdout.trim().split("\\R");
        if (rl.length < 2 || rl[0].isBlank() || rl[1].isBlank()) return null;
        Path top = Path.of(rl[0].trim()).toAbsolutePath().normalize();
        if (!base.equals(top) && git(base, List.of("check-ignore", "-q", base.toString())).status == 0) return null;
        Path rg = Path.of(rl[1].trim()), realIdx = (rg.isAbsolute() ? rg : base.resolve(rg)).normalize().resolve("index"), tmpIdx;
        try { tmpIdx = createTempFile("drift-git-index-", ".idx"); }
        catch (IOException e) { throw execErr("cannot create temporary git index", e); }
        try {
            if (isRegularFile(realIdx)) copy(realIdx, tmpIdx, StandardCopyOption.REPLACE_EXISTING);
            else deleteIfExists(tmpIdx);
            Set<String> excludes = new LinkedHashSet<>();
            for (Path ex : excludedDirs) {
                if (ex == null) continue;
                ex = ex.toAbsolutePath().normalize();
                if (ex.startsWith(top) && !ex.equals(top)) {
                    String rel = top.relativize(ex).toString().replace('\\', '/');
                    String probe = isRegularFile(ex) ? rel : (rel.endsWith("/") ? rel : rel + "/");
                    if (!rel.isBlank() && git(top, List.of("check-ignore", "-q", "--", probe)).status != 0) excludes.add(":(exclude)" + rel);
                }
            }
            List<String> addArgs = new ArrayList<>(List.of("-c", "core.safecrlf=false", "add", "-A", "--", "."));
            addArgs.addAll(excludes);
            Map<String, String> env = Map.of("GIT_INDEX_FILE", tmpIdx.toAbsolutePath().toString());
            if (git(top, env, addArgs).status != 0) return null;
            RunResult tree = git(top, env, List.of("write-tree"));
            String oid = tree.status == 0 ? tree.stdout.trim() : "";
            return oid.matches("[0-9a-f]{40}|[0-9a-f]{64}") ? new Snapshot(top, oid) : null;
        } catch (IOException e) {
            throw execErr("cannot capture git worktree snapshot", e);
        } finally {
            try { deleteIfExists(tmpIdx); } catch (IOException ignored) {}
        }
    }

    /**
     * Returns the sorted unique absolute paths changed between each snapshot in {@code fromTrees}
     * and {@code toTree}, or {@code null} when a tree object is missing or cannot be diffed.
     */
    static List<String> diffTrees(Path top, List<String> fromTrees, String toTree) throws MojoExecutionException {
        Set<String> changed = new TreeSet<>();
        for (String from : fromTrees) {
            if (from.equals(toTree)) continue;
            RunResult diff = git(top, List.of("-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", from, toTree));
            if (diff.status != 0) return null;
            for (String line : diff.stdout.split("\\R")) {
                String rel = line.trim();
                if (!rel.isEmpty()) changed.add(abs(top.resolve(rel)));
            }
        }
        return new ArrayList<>(changed);
    }

    static SnapshotInfo parseProveSnapshots(List<String> lines) {
        String text = String.join("\n", lines);
        Matcher block = COMPLETE_TRUE.matcher(text).find() ? SNAPSHOTS_BLOCK.matcher(text) : null;
        if (block == null || !block.find()) return new SnapshotInfo(false, List.of());
        List<String> out = new ArrayList<>();
        for (Matcher hex = HEX_OID.matcher(block.group(1)); hex.find(); ) out.add(hex.group(1));
        return out.isEmpty() ? new SnapshotInfo(false, List.of()) : new SnapshotInfo(true, out);
    }

    /**
     * Fast path for the common single-snapshot case: when there is exactly one non-empty event
     * shard in {@code eventsDir} and its sidecar carries a valid {@code snapshot} OID, returns it
     * without spawning {@code drift prove --json}. Returns {@code null} whenever multiple shards,
     * missing sidecars or missing snapshots require full kernel freshness resolution.
     */
    static SnapshotInfo trySingleSnapshot(Path eventsDir) {
        if (!isDirectory(eventsDir)) return null;
        try (var stream = list(eventsDir)) {
            List<Path> jsonls = new ArrayList<>(), metas = new ArrayList<>();
            for (Path p : stream.toList()) {
                String n = p.getFileName().toString();
                if (n.endsWith(".jsonl")) jsonls.add(p);
                else if (n.endsWith(".meta.json")) metas.add(p);
            }
            if (jsonls.size() != 1 || metas.size() != 1) return null;
            Path jsonl = jsonls.get(0), meta = metas.get(0);
            String base = jsonl.getFileName().toString();
            String wantMeta = base.substring(0, base.length() - 6) + ".meta.json";
            if (!meta.getFileName().toString().equals(wantMeta) || size(jsonl) == 0) return null;
            Matcher m = SNAP_FIELD.matcher(readString(meta, UTF_8));
            return m.find() ? new SnapshotInfo(true, List.of(m.group(1))) : null;
        } catch (IOException e) {
            return null;
        }
    }

    private record RunResult(int status, String stdout) {}

    private static RunResult git(Path workDir, List<String> args) throws MojoExecutionException {
        return git(workDir, Map.of(), args);
    }

    private static RunResult git(Path workDir, Map<String, String> extraEnv, List<String> args)
            throws MojoExecutionException {
        List<String> cmd = new ArrayList<>(List.of("git", "-C", workDir.toString()));
        cmd.addAll(args);
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            Map<String, String> env = pb.environment();
            env.put("GIT_OPTIONAL_LOCKS", "0");
            env.put("GIT_NO_REPLACE_OBJECTS", "1");
            env.putAll(extraEnv);
            Process p = pb.start();
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            Thread errDrain = new Thread(() -> {
                try (InputStream e = p.getErrorStream()) { e.transferTo(OutputStream.nullOutputStream()); }
                catch (IOException ignored) {}
            });
            errDrain.setDaemon(true);
            errDrain.start();
            try (InputStream in = p.getInputStream()) { in.transferTo(stdout); }
            errDrain.join(5_000);
            if (!p.waitFor(2, TimeUnit.MINUTES)) { p.destroyForcibly(); return new RunResult(1, ""); }
            return new RunResult(p.exitValue(), stdout.toString(UTF_8));
        } catch (IOException e) { return new RunResult(1, ""); }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw execErr("interrupted while running git", e);
        }
    }
}
