package drift.maven;

import static java.lang.Integer.parseInt;
import static java.lang.Math.*;
import static java.lang.System.*;
import static java.lang.Thread.currentThread;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.Files.*;
import static java.util.List.of;
import static java.util.concurrent.TimeUnit.*;
import java.io.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.regex.*;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.logging.Log;

/**
 * The drift command the build runs: configured via {@code <cli>} / {@code -Ddrift.cli}, else
 * {@code drift} on {@code PATH}. Accepts any CLI within the same MAJOR.MINOR compatibility window
 * on schema 0.3 so patch releases stay decoupled without requiring a Maven Central CLI binary.
 */
final class Cli {
    static Pattern pat(String r) { return Pattern.compile(r); }
    static final Pattern VERSION = pat("^drift (\\S+)"),
            SCHEMA = pat("\\(schema ([^,\\s)]+)"),
            BUILD = pat(", build ([^)\\s]+)\\)"),
            IDENT = pat("[0-9A-Za-z-]+"),
            NUM = pat("0|[1-9]\\d*");
    static final String PROTOCOL_SCHEMA = "0.3",
            FIX_CLI = ": install a compatible drift or set <cli> / -Ddrift.cli",
            NO_SUP = "cannot supervise drift process tree: install setsid (util-linux), perl, or python3",
            PERL_SUP = "use POSIX;sub w{open my $h,'>',$ENV{DRIFT_SUP_RC};print $h $_[0];close $h}"
                    + "POSIX::setsid() or do{w(\"E:setsid:$!\");exit 1};"
                    + "$m=shift;pipe($r,$w) or do{w(\"E:pipe:$!\");exit 1};"
                    + "$p=fork();defined $p or do{w(\"E:fork:$!\");exit 1};"
                    + "if(!$p){close $r;open STDOUT,'>&',$w;open STDERR,'>&',$w if $m;close $w;exec{$ARGV[0]}@ARGV;exit 127}"
                    + "close $w;while(1){$n=sysread($r,$b,8192);if(!defined $n){w(\"E:read:$!\");exit 1}last if !$n;"
                    + "while(length $b){$k=syswrite(STDOUT,$b);if(!defined $k||$k<=0){w(\"E:write:$!\");exit 1}substr($b,0,$k,'')}}"
                    + "close $r;close STDOUT or do{w(\"E:close:$!\");exit 1};"
                    + "waitpid($p,0);$c=$?&127?128+($?&127):$?>>8;w(\"OK:$c\");exit $c",
            PY_SUP = "import os,subprocess as s,sys\nf=os.environ['DRIFT_SUP_RC']\ntry:\n"
                    + " os.setsid();m=sys.argv[1]=='1';r,w=os.pipe()\n"
                    + " p=s.Popen(sys.argv[2:],stdout=w,stderr=w if m else None);os.close(w)\n"
                    + " while b:=os.read(r,8192):\n  while b:b=b[os.write(1,b):]\n"
                    + " os.close(r);os.close(1);c=p.wait();c=128-c if c<0 else c\n"
                    + " open(f,'w').write(f'OK:{c}');sys.exit(c)\n"
                    + "except Exception as e:\n open(f,'w').write(f'E:{e}');sys.exit(1)",
            WIN_SUP = "$ErrorActionPreference='Stop';$rc=$env:DRIFT_SUP_RC;try{"
                    + "Add-Type 'using System;using System.Runtime.InteropServices;public class J{"
                    + "[DllImport(\"kernel32\",SetLastError=true)]static extern IntPtr CreateJobObjectW(IntPtr a,string n);"
                    + "[DllImport(\"kernel32\",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr j,int c,byte[] b,uint l);"
                    + "[DllImport(\"kernel32\",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr j,IntPtr p);"
                    + "[DllImport(\"kernel32\")]static extern IntPtr GetCurrentProcess();"
                    + "public static IntPtr I(){var j=CreateJobObjectW(IntPtr.Zero,null);"
                    + "if(j==IntPtr.Zero)throw new Exception(\"CreateJobObjectW:\"+Marshal.GetLastWin32Error());"
                    + "var b=new byte[IntPtr.Size==8?144:112];b[17]=0x20;"
                    + "if(!SetInformationJobObject(j,9,b,(uint)b.Length))throw new Exception(\"SetInformationJobObject:\"+Marshal.GetLastWin32Error());"
                    + "if(!AssignProcessToJobObject(j,GetCurrentProcess()))throw new Exception(\"AssignProcessToJobObject:\"+Marshal.GetLastWin32Error());"
                    + "return j;}}';"
                    + "$j=[J]::I();"
                    + "$si=New-Object System.Diagnostics.ProcessStartInfo($env:DRIFT_SUP_EXE);"
                    + "$si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;"
                    + "$n=[int]$env:DRIFT_SUP_ARGC;$a=@();for($i=0;$i-lt $n;$i++){$a+=[Environment]::GetEnvironmentVariable(\"DRIFT_SUP_ARG_$i\")};"
                    + "$si.Arguments=($a|%{'\"'+(($_ -replace '(\\\\+)\"','$1$1\"') -replace '\"','\\\"' -replace '(\\\\+)$','$1$1')+'\"'}) -join ' ';"
                    + "$p=[System.Diagnostics.Process]::Start($si);$o=[Console]::OpenStandardOutput();"
                    + "$p.StandardOutput.BaseStream.CopyTo($o);$o.Flush();$p.WaitForExit();"
                    + "[IO.File]::WriteAllText($rc,\"OK:$($p.ExitCode)\");exit $p.ExitCode"
                    + "}catch{$m=$_.Exception.Message;[Console]::Error.WriteLine($m);"
                    + "if($rc){try{[IO.File]::WriteAllText($rc,\"E:$m\")}catch{}};exit 1}";
    static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(10);
    static final int MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
    private static final Map<String, String> VERIFIED = new ConcurrentHashMap<>();

    final Path path;

    private Cli(Path path) {
        this.path = path.toAbsolutePath();
    }

    static MojoExecutionException execErr(String m) { return new MojoExecutionException(m); }
    static MojoExecutionException execErr(String m, Throwable e) { return new MojoExecutionException(m, e); }
    static String abs(Path p) { return p.toAbsolutePath().normalize().toString(); }

    /** The output of one run: exit status, captured lines, and whether capture hit the byte cap. */
    record Result(int status, List<String> lines, boolean truncated) {}
    private record Sig(String kind, String tool) {}

    static Cli locate(String configured, Log log) throws MojoExecutionException {
        return locate(configured, getenv("PATH"), log);
    }

    static Cli locate(String configured, String pathEnv, Log log) throws MojoExecutionException {
        if (configured != null && !configured.isBlank()) {
            var p = Path.of(configured).toAbsolutePath();
            if (!isExec(p)) throw execErr("drift.cli " + configured + " is not an executable file");
            return new Cli(p);
        }
        var p = findInPath(pathEnv, windows() ? "drift.exe" : "drift");
        if (p != null) {
            if (log != null) log.debug("drift: using " + p);
            return new Cli(p);
        }
        throw execErr("the drift command was not found on PATH: install drift with install.sh "
                + "(or install.ps1 on Windows) so it is on PATH, or configure <cli> / -Ddrift.cli");
    }

    static Path findInPath(String pathEnv, String name) {
        if (pathEnv == null || pathEnv.isEmpty()) return null;
        boolean win = windows();
        for (String d : pathEnv.split(Pattern.quote(File.pathSeparator))) {
            if (win && d.length() >= 2 && d.startsWith("\"") && d.endsWith("\"")) d = d.substring(1, d.length() - 1);
            if (d.isEmpty()) continue;
            try {
                var p = Path.of(d, name).toAbsolutePath();
                if (isExec(p)) return p;
            } catch (InvalidPathException ignored) {}
        }
        return null;
    }

    static boolean isExec(Path p) { return isRegularFile(p) && isExecutable(p); }

    /**
     * Fails unless the command reports a compatible drift SemVer version (same MAJOR.MINOR on
     * schema 0.3); warns on patch or build skew while keeping builds within one minor line green.
     */
    void requireVersion(String expected, String build, Log log) throws MojoExecutionException {
        try {
            String key = path + "\0" + getLastModifiedTime(path).toMillis() + "\0" + size(path);
            String sb = build == null ? "" : build, want = expected + "\0" + sb;
            if (want.equals(VERIFIED.get(key))) return;
            int[] exp = parseSemver(expected);
            if (exp == null) throw execErr("plugin version is not a valid SemVer: " + expected);
            var r = run(of("version"));
            var line = r.lines().isEmpty() ? "" : r.lines().get(0);
            var m = VERSION.matcher(line);
            var found = (r.status() == 0 && m.find()) ? m.group(1) : null;
            int[] got = parseSemver(found);
            if (got == null) throw execErr(path + " does not report a drift version: " + r.lines());
            var s = SCHEMA.matcher(line);
            if (!s.find()) throw execErr(path + " does not report a drift protocol schema: " + r.lines());
            if (!PROTOCOL_SCHEMA.equals(s.group(1))) {
                throw execErr(path + " reports schema " + s.group(1) + ", incompatible with plugin " + expected
                        + " (requires schema " + PROTOCOL_SCHEMA + ")" + FIX_CLI);
            }
            var win = exp[0] + "." + exp[1] + ".x";
            var pair = path + " is drift " + found + ", the plugin is " + expected;
            if (got[0] != exp[0] || got[1] != exp[1]) {
                throw execErr(pair + " (incompatible minor version; requires drift " + win + ")" + FIX_CLI);
            }
            if (!found.equals(expected) && log != null) {
                log.warn("drift: " + pair + " (accepted within " + win + " compatibility window)");
            }
            var b = BUILD.matcher(line);
            if (!sb.isEmpty() && b.find() && !b.group(1).equals(sb) && log != null) {
                log.warn("drift: " + path + " is build " + b.group(1) + ", the plugin is build " + sb
                        + ": re-run the release installer (or make install), or set <cli> to the same build");
            }
            VERIFIED.put(key, want);
        } catch (IOException e) { throw execErr("cannot stat " + path, e); }
    }

    static int[] parseSemver(String raw) {
        if (raw == null) return null;
        var s = raw.trim();
        int plus = s.indexOf('+'), dash;
        if (plus >= 0) { if (!okIds(s.substring(plus + 1), false)) return null; s = s.substring(0, plus); }
        if ((dash = s.indexOf('-')) >= 0) { if (!okIds(s.substring(dash + 1), true)) return null; s = s.substring(0, dash); }
        var parts = s.split("\\.", -1);
        if (parts.length != 3) return null;
        int[] out = new int[3];
        try {
            for (int i = 0; i < 3; i++) { if (!NUM.matcher(parts[i]).matches()) return null; out[i] = parseInt(parts[i]); }
            return out;
        } catch (NumberFormatException e) { return null; }
    }

    static boolean okIds(String s, boolean noLeadZero) {
        for (var p : s.split("\\.", -1)) if (!IDENT.matcher(p).matches() || (noLeadZero && p.matches("0\\d+"))) return false;
        return true;
    }

    /** The build identity the plugin was built with, empty when none. */
    static String pluginBuild() {
        try (var in = Cli.class.getResourceAsStream("build.properties")) {
            if (in == null) return "";
            var p = new Properties();
            p.load(in);
            var b = p.getProperty("build", "").trim();
            return b.startsWith("${") ? "" : b;
        } catch (IOException e) { return ""; }
    }

    Result run(List<String> args) throws MojoExecutionException { return exec(args, null, DEFAULT_TIMEOUT, MAX_OUTPUT_BYTES, Set.of()); }
    Result runToFile(List<String> args, Path out) throws MojoExecutionException { return exec(args, out, DEFAULT_TIMEOUT, MAX_OUTPUT_BYTES, Set.of()); }

    static List<String> windowsSupervisorCommand(String psExe) {
        return of(psExe, "-NoProfile", "-NonInteractive", "-Command", WIN_SUP);
    }

    static void putWindowsSupervisorEnv(Map<String, String> env, String rcPath, String exe, List<String> args) {
        env.put("DRIFT_SUP_RC", rcPath);
        env.put("DRIFT_SUP_EXE", exe);
        env.put("DRIFT_SUP_ARGC", "" + args.size());
        for (int i = 0; i < args.size(); i++) env.put("DRIFT_SUP_ARG_" + i, args.get(i));
    }

    Result exec(List<String> args, Path stdoutFile, Duration timeout, int maxBytes, Set<String> disabled)
            throws MojoExecutionException {
        if (timeout == null || timeout.isZero() || timeout.isNegative()) throw new IllegalArgumentException("timeout");
        if (maxBytes < 0) throw new IllegalArgumentException("maxBytes");
        String exe = path.toString(), label = args.isEmpty() ? exe : exe + " " + String.join(" ", args);
        boolean merge = stdoutFile == null;
        Path rcFile;
        try { rcFile = createTempFile("drift-rc-", ".tmp"); }
        catch (IOException e) { throw execErr("cannot create supervisor status file", e); }
        var cmd = new ArrayList<String>();
        var extraEnv = new HashMap<String, String>();
        try {
            var sig = buildSupervisedCmd(cmd, extraEnv, rcFile, exe, args, merge, disabled);
            var pb = new ProcessBuilder(cmd);
            pb.environment().putAll(extraEnv);
            if (merge) pb.redirectErrorStream(true);
            else pb.redirectOutput(stdoutFile.toFile());
            Process p;
            try { p = pb.start(); } catch (IOException e) { throw execErr("cannot run " + path, e); }
            closeQuiet(p.getOutputStream());
            var stream = merge ? p.getInputStream() : p.getErrorStream();
            var out = new ByteArrayOutputStream();
            var aborted = new AtomicBoolean();
            var trunc = new AtomicBoolean();
            var err = new AtomicReference<IOException>();
            var reader = new Thread(() -> {
                byte[] buf = new byte[8192];
                int cap = 0;
                try (var in = stream) {
                    for (int n; (n = in.read(buf)) != -1; ) {
                        int keep = min(n, maxBytes - cap);
                        if (keep > 0) { out.write(buf, 0, keep); cap += keep; }
                        if (n > keep) trunc.set(true);
                    }
                } catch (IOException e) { if (!aborted.get()) err.set(e); }
            }, "drift-cli-drain");
            reader.setDaemon(true);
            reader.start();

            long ns = max(1L, timeout.toNanos()), dl = nanoTime() + ns;
            boolean ok = false, intr = false;
            MojoExecutionException errEx = null;
            try {
                if (!p.waitFor(ns, NANOSECONDS)) throw execErr(label + " did not finish in " + fmt(timeout));
                var m = "";
                try { if (isRegularFile(rcFile)) m = readString(rcFile, UTF_8).trim(); }
                catch (IOException e) { throw execErr("cannot read supervisor status for " + path, e); }
                if (!m.startsWith("OK:")) throw execErr("drift output relay/setup failed for " + path + ": " + (m.isEmpty() ? "missing completion status" : m));
                int status;
                try { status = parseInt(m.substring(3)); }
                catch (NumberFormatException e) { throw execErr("invalid supervisor status: " + m, e); }
                reader.join(max(1L, remMs(dl)));
                if (reader.isAlive()) throw execErr(label + " did not finish in " + fmt(timeout) + " (stdout held open)");
                if (err.get() != null) throw execErr("cannot read output of " + path, err.get());
                var text = out.toString(UTF_8);
                ok = true;
                return new Result(status, text.isEmpty() ? of() : of(text.split("\\R")), trunc.get());
            } catch (InterruptedException e) {
                intr = true;
                throw errEx = execErr("interrupted while running " + path, e);
            } catch (MojoExecutionException e) {
                throw errEx = e;
            } finally {
                if (!ok && !aborted.get()) {
                    try { abort(p, sig, reader, aborted); }
                    catch (MojoExecutionException ce) { if (errEx != null) errEx.addSuppressed(ce); else throw ce; }
                }
                closeQuiet(p.getErrorStream(), p.getInputStream());
                if (intr) currentThread().interrupt();
            }
        } finally {
            for (var f : of(rcFile, Path.of(rcFile + ".c"))) try { deleteIfExists(f); } catch (IOException ignored) {}
        }
    }

    static Sig buildSupervisedCmd(List<String> cmd, Map<String, String> env, Path rcFile,
            String exe, List<String> args, boolean merge, Set<String> off) throws MojoExecutionException {
        var envPath = getenv("PATH");
        if (windows()) {
            var ps = off.contains("powershell") ? null : firstExec(
                    getenv("SystemRoot") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    findInPath(envPath, "pwsh.exe"), findInPath(envPath, "powershell.exe"));
            if (ps == null) throw execErr("cannot supervise drift process tree on Windows: powershell.exe or pwsh.exe is required");
            cmd.addAll(windowsSupervisorCommand(ps));
            putWindowsSupervisorEnv(env, rcFile.toString(), exe, args);
            return null;
        }
        env.put("DRIFT_SUP_RC", rcFile.toString());
        var sid = tool(off, null, "setsid");
        var sh = off.contains("sh") ? null : firstExec("/bin/sh");
        var cat = tool(Set.of(), null, "cat");
        if (sid != null && sh != null && cat != null) {
            var sc = "f=$DRIFT_SUP_RC;c=$1;shift;(\"$@\"" + (merge ? " 2>&1" : "")
                    + ";echo $? >\"$f.c\")|\"$c\"||{ echo \"E:relay:$?\" >\"$f\";exit 1; };"
                    + "r=$(\"$c\" \"$f.c\" 2>/dev/null)||r=;"
                    + "case \"$r\" in ''|*[!0-9]*) echo \"E:status\" >\"$f\";exit 1;; esac;"
                    + "echo \"OK:$r\" >\"$f\"||exit 1;exit \"$r\"";
            return addCmd(cmd, of(sid, "--", sh, "-c", sc, "_", cat, exe), args, "sh", sh);
        }
        var perl = tool(off, envPath, "perl");
        if (perl != null) return addCmd(cmd, of(perl, "-e", PERL_SUP, merge ? "1" : "0", exe), args, "perl", perl);
        var py = tool(off, envPath, "python3");
        if (py != null) return addCmd(cmd, of(py, "-c", PY_SUP, merge ? "1" : "0", exe), args, "py", py);
        throw execErr(NO_SUP);
    }

    static Sig addCmd(List<String> cmd, List<String> head, List<String> args, String kind, String tool) {
        cmd.addAll(head); cmd.addAll(args); return new Sig(kind, tool);
    }

    static String tool(Set<String> off, String envPath, String name) {
        return off.contains(name) ? null : firstExec("/usr/bin/" + name, "/bin/" + name, findInPath(envPath, name));
    }

    static String firstExec(Object... cs) {
        for (var o : cs) {
            if (o != null) {
                String c = o.toString();
                if (!c.isEmpty()) try { if (isExec(Path.of(c))) return c; } catch (InvalidPathException ignored) {}
            }
        }
        return null;
    }

    static long after(long ms) { return nanoTime() + MILLISECONDS.toNanos(ms); }
    static long remMs(long end) { return NANOSECONDS.toMillis(end - nanoTime()); }

    static void abort(Process p, Sig sig, Thread reader, AtomicBoolean aborted) throws MojoExecutionException {
        aborted.set(true);
        boolean[] intr = { Thread.interrupted() };
        List<ProcessHandle> kids = of();
        try { kids = p.toHandle().descendants().toList(); } catch (UnsupportedOperationException ignored) {}
        p.destroyForcibly();
        kids.forEach(ProcessHandle::destroyForcibly);
        int kr = sig != null ? signalGroup(sig, p.pid(), true, intr) : 1;
        closeQuiet(p.getInputStream(), p.getErrorStream());
        reader.interrupt();
        try {
            waitProc(p, 2_000, intr);
            int st = 1;
            if (sig != null) {
                long end = after(500);
                while ((st = signalGroup(sig, p.pid(), false, intr)) == 0 && remMs(end) > 0) {
                    try { Thread.sleep(10); } catch (InterruptedException e) { intr[0] = true; }
                }
            }
            long kEnd = after(1_000), jEnd = after(2_000);
            for (var k : kids) {
                for (long r; k.isAlive() && (r = remMs(kEnd)) > 0; ) {
                    try { k.onExit().get(r, MILLISECONDS); }
                    catch (InterruptedException e) { intr[0] = true; }
                    catch (ExecutionException | TimeoutException e) { break; }
                }
            }
            for (long r; reader.isAlive() && (r = remMs(jEnd)) > 0; ) {
                try { reader.join(r); } catch (InterruptedException e) { intr[0] = true; }
            }
            if (sig != null && (kr < 0 || st < 0)) throw execErr("cannot terminate drift process group " + p.pid() + " via " + sig.tool());
        } finally { if (intr[0]) currentThread().interrupt(); }
    }

    static boolean waitProc(Process p, long ms, boolean[] intr) {
        for (long end = after(ms), r; (r = remMs(end)) > 0; ) {
            try { return p.waitFor(r, MILLISECONDS); } catch (InterruptedException e) { intr[0] = true; }
        }
        return !p.isAlive();
    }

    /** Returns 0 if group received signal (alive/killed), 1 if ESRCH (gone), -1 on signaler failure. */
    static int signalGroup(Sig sig, long pgid, boolean kill, boolean[] intr) {
        try {
            var pg = "" + pgid;
            var c = switch (sig.kind()) {
                case "sh" -> of(sig.tool(), "-c", "kill \"$1\" -\"$2\" 2>/dev/null", "_", kill ? "-KILL" : "-0", pg);
                case "perl" -> of(sig.tool(), "-e", "use Errno;exit(kill($ARGV[0],-$ARGV[1])?0:$!{ESRCH}?1:2)", kill ? "KILL" : "0", pg);
                default -> of(sig.tool(), "-c",
                        "import errno,os,sys\ntry: os.killpg(int(sys.argv[2]),int(sys.argv[1])); sys.exit(0)\n"
                                + "except OSError as e: sys.exit(1 if e.errno==errno.ESRCH else 2)",
                        kill ? "9" : "0", pg);
            };
            var k = new ProcessBuilder(c).redirectErrorStream(true).start();
            if (!waitProc(k, 1_000, intr)) { k.destroyForcibly(); return -1; }
            int rc = k.exitValue();
            return rc == 0 ? 0 : (rc == 1 ? 1 : -1);
        } catch (IOException e) { return -1; }
    }

    static void closeQuiet(Closeable... cs) {
        for (var c : cs) if (c != null) try { c.close(); } catch (IOException ignored) {}
    }

    static String fmt(Duration d) {
        long ms = d.toMillis();
        if (ms > 0 && ms % 60_000L == 0) { long m = ms / 60_000L; return m + (m == 1 ? " minute" : " minutes"); }
        if (ms > 0 && ms % 1_000L == 0) { long s = ms / 1_000L; return s + (s == 1 ? " second" : " seconds"); }
        return ms + " ms";
    }

    static boolean windows() {
        return getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }
}
