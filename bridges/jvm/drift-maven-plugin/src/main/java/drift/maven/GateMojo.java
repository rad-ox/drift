package drift.maven;

import static java.nio.file.Files.*;
import static drift.maven.Cli.*;
import java.io.*;
import java.nio.file.Path;
import java.util.*;
import drift.MutationRunner;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.plugin.*;
import org.apache.maven.plugins.annotations.*;
import org.apache.maven.plugins.annotations.Mojo;

/**
 * Gates every contract of the area against the events the tests wrote and fails the build
 * when one is not green. By default ({@code -Ddrift.mode=gate}) it runs {@code drift gate}:
 * approved area and contract, and a green proof of the current contract version. With
 * {@code -Ddrift.mode=prove} it runs {@code drift prove}: workers without approval authority
 * verify that the tests prove the current contract version before the owner approves it.
 */
@Mojo(name = "gate", defaultPhase = LifecyclePhase.VERIFY, threadSafe = true,
        requiresDependencyResolution = ResolutionScope.TEST)
public final class GateMojo extends DriftMojo {
    /** {@code gate} (default) or {@code prove} (proof of the current version without requiring approval). */
    @Parameter(property = "drift.mode", defaultValue = "gate")
    String mode;

    /** Optional base contract file or directory for case-level proof reuse ({@code --base}). */
    @Parameter(property = "drift.base")
    String base;

    /** Set by prepare when the test selection was narrowed for feedback. */
    @Parameter(property = "drift.feedback", defaultValue = "false")
    boolean feedback;

    /** Runs the opt-in mutation pass after ordinary tests. */
    @Parameter(property = "drift.mutants", defaultValue = "false")
    boolean mutants;

    /** Includes {@code --when} branch mutants when {@code drift.mutants=true}. */
    @Parameter(property = "drift.mutants.when", defaultValue = "false")
    boolean mutantsWhen;

    /** Optional mutant cap ({@code --budget N}) when {@code drift.mutants=true}. */
    @Parameter(property = "drift.mutants.budget")
    Integer mutantsBudget;

    /** Comma-separated changed source paths, rooted at the Maven module. */
    @Parameter(property = "drift.changed")
    String changed;

    /** Optional level filter ({@code --at}, e.g. {@code unit} or {@code field}). */
    @Parameter(property = "drift.at")
    String at;

    /** Optional prerequisite phase gate ({@code --phase}, {@code execution} or {@code release}). */
    @Parameter(property = "drift.phase")
    String phase;

    /** Optional gate attestation file path ({@code --attest FILE}). */
    @Parameter(property = "drift.attest")
    String attest;

    /** Optional pre-fix proof/gate report for F2P gating ({@code --compare-before FILE}). */
    @Parameter(property = "drift.compareBefore")
    String compareBefore;

    /** Optional explain flag ({@code --explain}). */
    @Parameter(property = "drift.explain", defaultValue = "false")
    boolean explain;

    private static MojoFailureException failMojo(String m) { return new MojoFailureException(m); }

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        if (skipped("gate")) {
            return;
        }
        String command = mode == null ? "gate" : mode.trim();
        if (!command.equals("gate") && !command.equals("prove")) {
            throw execErr("drift.mode must be gate or prove, found " + mode);
        }
        requireArea();
        if (!isDirectory(contracts())) {
            throw failMojo("drift: " + contracts() + " is missing: there is no contract to " + command);
        }
        if (!hasEvents()) {
            throw failMojo("drift: " + events() + " is missing: no test tagged with @DriftCase ran,"
                    + " or prepare did not run before the tests");
        }
        if (feedback) {
            getLog().warn("drift: narrowed selection is feedback, not a proof; run without drift.changed for the gate");
            return;
        }
        Cli c = cli();
        Path mutantManifest = null, mutationEvents = null;
        var bld = project.getBuild();
        if (mutants) {
            mutantManifest = output.toPath().resolve("mutants.json");
            mutationEvents = output.toPath().resolve("mutation-events");
            getLog().info("drift: generating mutation manifest " + mutantManifest);
            List<String> mArgs = new ArrayList<>(List.of("mutants", contracts().toString(), "--out", mutantManifest.toString()));
            appendStateDir(mArgs);
            if (mutantsWhen) mArgs.add("--when");
            if (mutantsBudget != null) {
                mArgs.addAll(List.of("--budget", mutantsBudget.toString(), "--events", events().toString()));
            }
            Cli.Result manifest = c.run(mArgs);
            log(manifest);
            if (manifest.status() != 0) throw failMojo("drift: could not generate the mutation manifest");
            LinkedHashSet<String> cp = new LinkedHashSet<>(List.of(bld.getTestOutputDirectory(), bld.getOutputDirectory()));
            for (Artifact a : project.getTestArtifacts()) {
                File f = a.getFile();
                if (f != null && f.exists()) cp.add(abs(f.toPath()));
            }
            try {
                MutationRunner.run(mutantManifest, resolved(), events(), mutationEvents, List.copyOf(cp));
            } catch (IOException | IllegalArgumentException e) {
                throw execErr("drift mutation runner failed", e);
            }
            getLog().info("drift: mutation results written to " + mutationEvents);
        }
        List<String> args = new ArrayList<>(List.of(command, contracts().toString(), "--events",
                events().toString(), "--test-classes", bld.getTestOutputDirectory()));
        appendStateDir(args);
        addFlag(args, "--at", at);
        if (explain) args.add("--explain");
        if (command.equals("gate")) {
            addFlag(args, "--phase", phase);
            addPathFlag(args, "--attest", attest);
            addPathFlag(args, "--compare-before", compareBefore);
        }
        if (mutants) {
            args.addAll(List.of("--mutants", mutantManifest.toString(), "--mutation-events", mutationEvents.toString()));
        }
        if (set(base)) {
            args.addAll(List.of("--base", base.trim()));
            if (set(changed)) {
                if ("auto".equals(changed.trim())) {
                    String st = project.getProperties().getProperty("drift.auto.state", "");
                    if ("none".equals(st)) args.add("--changed-none");
                    else if ("list".equals(st)) addFlag(args, "--changed-list", project.getProperties().getProperty("drift.auto.list", ""));
                } else {
                    Path mod = project.getBasedir().toPath();
                    for (String raw : changed.split(",")) {
                        if (!raw.isBlank()) {
                            Path p = Path.of(raw.trim());
                            args.add("--changed");
                            args.add(abs(p.isAbsolute() ? p : mod.resolve(p)));
                        }
                    }
                }
            }
        }
        Cli.Result r = c.run(args);
        log(r);
        if (r.status() == 1) {
            throw failMojo("drift: the " + (command.equals("prove") ? "proof" : "gate")
                    + " is not green; see the contracts above");
        }
        if (r.status() != 0) throw execErr("drift " + command + " failed with status " + r.status());
    }

    private static void addFlag(List<String> args, String flag, String val) {
        if (set(val)) { args.add(flag); args.add(val.trim()); }
    }

    private void addPathFlag(List<String> args, String flag, String raw) {
        if (!set(raw)) return;
        Path p = Path.of(raw.trim());
        if (!p.isAbsolute()) p = project.getBasedir().toPath().resolve(p).normalize();
        args.add(flag);
        args.add(p.toString());
    }
}
