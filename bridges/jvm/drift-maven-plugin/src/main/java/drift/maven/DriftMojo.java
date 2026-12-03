package drift.maven;

import static drift.maven.Cli.abs;
import static java.nio.file.Files.*;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.*;
import org.apache.maven.plugin.descriptor.PluginDescriptor;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;

/** What prepare and gate share: the area, the output directory and the drift command. */
abstract class DriftMojo extends AbstractMojo {
    /** The DRIFT area of the module: config.toml, profiles/ and contracts/. */
    @Parameter(property = "drift.area", defaultValue = "${project.basedir}/.drift")
    File area;

    /** Optional external shadow-mode state directory (passed as --state-dir; contains .drift/). */
    @Parameter(property = "drift.stateDir")
    File stateDir;

    /** Where the resolved views and the events go; a clean build removes them. */
    @Parameter(property = "drift.output", defaultValue = "${project.build.directory}/drift")
    File output;

    /** The drift command; configured via {@code <cli>} or {@code -Ddrift.cli}, else {@code drift} on {@code PATH}. */
    @Parameter(property = "drift.cli")
    String cli;

    /** Skips both goals. */
    @Parameter(property = "drift.skip", defaultValue = "false")
    boolean skip;

    @Parameter(property = "skipTests", defaultValue = "false")
    boolean skipTests;

    @Parameter(property = "maven.test.skip", defaultValue = "false")
    boolean mavenTestSkip;

    /** Policy when .drift/ directory is completely absent: auto (skip unadopted child in reactor), skip, or fail. */
    @Parameter(property = "drift.missingArea", defaultValue = "auto")
    String missingArea;

    @Parameter(defaultValue = "${session}", readonly = true)
    MavenSession mavenSession;

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    MavenProject project;

    @Parameter(defaultValue = "${plugin}", readonly = true, required = true)
    PluginDescriptor plugin;

    /** Tests that do not run produce no proof, so neither goal has anything to do. */
    boolean skipped(String goal) {
        if (skip) { getLog().info("drift: " + goal + " skipped (drift.skip)"); return true; }
        if (skipTests || mavenTestSkip) {
            getLog().warn("drift: tests are skipped, so no proof is produced and " + goal + " does not run");
            return true;
        }
        if (!exists(effectiveArea())) {
            String p = missingArea == null ? "auto" : missingArea.trim().toLowerCase();
            if ("skip".equals(p) || ("auto".equals(p) && reactorHasAdoptedSibling())) {
                getLog().info("drift: " + goal + " skipped (module has no .drift directory)");
                return true;
            }
        }
        return false;
    }

    private boolean reactorHasAdoptedSibling() {
        var ps = mavenSession == null ? null : mavenSession.getProjects();
        if (ps == null || ps.size() <= 1) return false;
        return ps.stream().anyMatch(p -> p.getBasedir() != null && isRegularFile(p.getBasedir().toPath().resolve(".drift/config.toml")));
    }

    Path effectiveArea() { return stateDir != null ? stateDir.toPath().resolve(".drift") : area.toPath(); }
    static boolean set(String v) { return v != null && !v.isBlank(); }
    void appendStateDir(List<String> args) { if (stateDir != null) { args.add("--state-dir"); args.add(abs(stateDir.toPath())); } }
    Path contracts() { return effectiveArea().resolve("contracts"); }
    Path events() { return output.toPath().resolve("events"); }
    Path resolved() { return output.toPath().resolve("resolved"); }

    boolean hasEvents() throws MojoExecutionException {
        Path ev = events();
        if (isRegularFile(ev)) return true;
        if (!isDirectory(ev)) return false;
        try (var s = list(ev)) { return s.anyMatch(p -> p.toString().endsWith(".jsonl")); }
        catch (java.io.IOException e) { throw Cli.execErr("cannot read " + ev, e); }
    }

    /** The area must be adopted: its configuration is what the owner approves first. */
    void requireArea() throws MojoExecutionException {
        Path config = effectiveArea().resolve("config.toml");
        if (!isRegularFile(config)) {
            String nl = System.lineSeparator();
            throw Cli.execErr("DRIFT is not adopted in this module: " + config + " is missing." + nl
                    + "Create it, then ask the owner to approve it with drift approve " + config
                    + " --by <owner>:" + nl + nl + "drift = \"0.3\"" + nl + "kind = \"config\"" + nl + nl
                    + "[area]" + nl + "owner = \"<owner>\"" + nl);
        }
    }

    Cli cli() throws MojoExecutionException {
        Cli c = Cli.locate(cli, getLog());
        c.requireVersion(plugin.getVersion(), Cli.pluginBuild(), getLog());
        return c;
    }

    void log(Cli.Result r) {
        for (String line : r.lines()) {
            getLog().info(line);
        }
    }
}
