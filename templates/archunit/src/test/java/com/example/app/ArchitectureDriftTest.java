package com.example.app;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.EvaluationResult;
import drift.Drift;
import drift.DriftCase;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

class ArchitectureDriftTest {
    private static final String CONTRACT = "arch-layers";
    private static final String SERVICES = "services-no-web-dependency";
    private static final String CYCLES = "no-package-cycles";

    private record RuleSpec(
            Function<String, DescribedPredicate<JavaClass>> eligible,
            Function<String, ArchRule> archRule) {}

    private static final Map<String, RuleSpec> RULES = Map.of(
            "ARCH-001", new RuleSpec(
                    base -> resideInAPackage(base + ".service.."),
                    base -> noClasses().should().dependOnClassesThat()
                            .resideInAPackage(base + ".web..")),
            "ARCH-002", new RuleSpec(
                    base -> resideInAPackage(slicePattern(base)),
                    base -> slices().matching(slicePattern(base)).should().beFreeOfCycles()));

    @Test
    @DriftCase(contract = CONTRACT, cases = {SERVICES}, level = "unit", strictWhen = true)
    void servicesDoNotDependOnWeb() {
        verifyRule(SERVICES);
    }

    @Test
    @DriftCase(contract = CONTRACT, cases = {CYCLES}, level = "unit", strictWhen = true)
    void packagesHaveNoCycles() {
        verifyRule(CYCLES);
    }

    private static void verifyRule(String caseId) {
        var c = Drift.expect(CONTRACT, caseId);
        String basePackage = c.whenString("base_package");
        String ruleId = c.whenString("rule_id");
        RuleSpec spec = RULES.get(ruleId);
        if (spec == null) {
            throw new IllegalArgumentException("Unknown architecture rule_id: " + ruleId);
        }

        JavaClasses eligibleClasses = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages(basePackage)
                .that(spec.eligible().apply(basePackage));
        int eligibleCount = eligibleClasses.size();
        // Let the contract's min: 1 reject an empty scan through the same proof path.
        ArchRule rule = spec.archRule().apply(basePackage).allowEmptyShould(true);
        EvaluationResult result = rule.evaluate(eligibleClasses);
        c.verify("analyzed_classes", eligibleCount, "violations", result.getFailureReport().getDetails().size());
    }

    private static String slicePattern(String basePackage) {
        return basePackage + ".(*)..";
    }
}
