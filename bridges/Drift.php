<?php
declare(strict_types=1);

namespace Drift;

use RuntimeException;

/**
 * Zero-dependency PHP 8.2+ forward verification bridge for DRIFT.
 * Consumes precompiled drift.bridge-plan/2 plans and conforms to drift.bridge-capabilities/1.
 */
final class Drift
{
    public const VERSION = 'drift.php@0.12.2';
    public const BRIDGE_RUNTIME_BASELINE = 'php-8.2-cli';
    public const CAPABILITIES = ['predicates', 'projections', 'forbid_keys', 'not_in', 'case_frames', 'counterexample_replay', 'in_process_mutants'];
    public const SUPPORTED_REL_KEYS = ['eq', 'in', 'not_in', 'min', 'max', 'len', 'min_len', 'max_len', 'non_empty', 'prefix', 'suffix', 'contains', 'forbid_keys', 'allowed_keys', 'le_field', 'ge_field', 'eq_field', 'sum_fields', 'monotonic', 'step_max_delta', 'sum_total', 'approx', 'abs_tol', 'rel_tol', 'balance_fields'];

    public static function bridgeCapabilities(): array
    {
        return ['schema' => 'drift.bridge-capabilities/1', 'bridge' => 'drift.php', 'version' => self::VERSION, 'runtime_baseline' => self::BRIDGE_RUNTIME_BASELINE, 'capabilities' => self::CAPABILITIES];
    }

    public static function requireCapabilities(array $required): void
    {
        foreach ($required as $cap) {
            if (!in_array((string)$cap, self::CAPABILITIES, true)) self::reject('bridge.capability_unsupported:' . (string)$cap);
        }
    }

    public static function resolvePointer(array $doc, string $pointer): array
    {
        if ($pointer === '' || $pointer === '/') return [true, $doc];
        if ($pointer[0] !== '/') return [array_key_exists($pointer, $doc), $doc[$pointer] ?? null];
        $cur = $doc;
        foreach (explode('/', substr($pointer, 1)) as $rawSeg) {
            $seg = str_replace(['~1', '~0'], ['/', '~'], $rawSeg);
            if (!is_array($cur) || !array_key_exists($seg, $cur)) return [false, null];
            $cur = $cur[$seg];
        }
        return [true, $cur];
    }

    private static function isFiniteNum(mixed $v): bool
    {
        return (is_int($v) || is_float($v)) && !is_nan((float)$v) && !is_infinite((float)$v);
    }

    private static function valuesEqual(mixed $a, mixed $b): bool
    {
        if (is_bool($a) || is_bool($b)) return is_bool($a) && is_bool($b) && $a === $b;
        if (self::isFiniteNum($a) || self::isFiniteNum($b)) return self::isFiniteNum($a) && self::isFiniteNum($b) && abs((float)$a - (float)$b) <= 1e-9;
        if ($a === null || $b === null) return $a === null && $b === null;
        if (is_array($a) && is_array($b)) {
            if (count($a) !== count($b)) return false;
            if (array_is_list($a) && array_is_list($b)) {
                foreach ($a as $i => $av) if (!self::valuesEqual($av, $b[$i])) return false;
                return true;
            }
            foreach ($a as $k => $av) if (!array_key_exists($k, $b) || !self::valuesEqual($av, $b[$k])) return false;
            return true;
        }
        return $a === $b;
    }

    private static function frameMetadata(mixed $val): bool
    {
        if (!is_array($val)) return false;
        foreach ($val as $v) {
            if (is_int($v) && $v >= 0) continue;
            if (!is_array($v) || array_diff(array_keys($v), ['writes', 'operations', 'events', 'before', 'after', 'observed'])) return false;
        }
        return $val === [] || !array_is_list($val);
    }

    private static function hasKeyRecursive(mixed $val, string $fk, bool $isRoot = true, int $depth = 0): bool
    {
        if ($depth > 64) self::reject('observation.incomplete: max_depth_exceeded (> 64)');
        if (!is_array($val)) return false;
        if (($val['_truncated'] ?? false) === true || ($val['__truncated__'] ?? false) === true)
            self::reject('observation.incomplete: truncated_capture');
        if (array_is_list($val)) {
            foreach ($val as $item) if (self::hasKeyRecursive($item, $fk, false, $depth + 1)) return true;
            return false;
        }
        if (array_key_exists($fk, $val)) return true;
        foreach ($val as $k => $v) {
            if (!($isRoot && (string)$k === '_frame' && self::frameMetadata($v)) && self::hasKeyRecursive($v, $fk, false, $depth + 1)) return true;
        }
        return false;
    }

    private static function reject(string $message): never
    {
        throw new RuntimeException($message);
    }

    private static function rejectValue(string $key, string $detail): never
    {
        self::reject("then.{$key}: {$detail}");
    }

    public static function checkValue(string $key, mixed $actual, mixed $expected, bool $actualPresent = true, array $observed = [], array $projThen = [], array $whenEnv = []): void
    {
        if (is_float($actual) && (is_nan($actual) || is_infinite($actual))) self::rejectValue($key, 'non-finite float');
        if (!is_array($expected) || array_is_list($expected)) {
            if (!$actualPresent || !self::valuesEqual($actual, $expected)) self::rejectValue($key, 'mismatch');
            return;
        }
        if (!$expected) self::rejectValue($key, 'empty predicate');
        foreach (array_keys($expected) as $op) if (!in_array((string)$op, self::SUPPORTED_REL_KEYS, true)) self::rejectValue($key, "unsupported operator {$op}");
        $len = is_string($actual) ? (function_exists('mb_strlen') ? mb_strlen($actual, 'UTF-8') : preg_match_all('/./us', $actual)) : (is_array($actual) ? count($actual) : -1);
        if (array_key_exists('eq', $expected) && (!$actualPresent || !self::valuesEqual($actual, $expected['eq']))) self::rejectValue($key, 'eq violation');
        $series = array_key_exists('monotonic', $expected) || array_key_exists('sum_total', $expected) || array_key_exists('step_max_delta', $expected);
        if (array_key_exists('in', $expected)) {
            $okIn = is_array($expected['in']) && $actualPresent && array_reduce($expected['in'], fn($acc, $c) => $acc || self::valuesEqual($actual, $c), false);
            if (!$okIn) self::rejectValue($key, 'not in allowed set');
        }
        if (array_key_exists('not_in', $expected)) {
            if (!$actualPresent || $actual === null) self::rejectValue($key, 'null in not_in');
            if (is_array($expected['not_in'])) {
                foreach ($expected['not_in'] as $forb) if (self::valuesEqual($actual, $forb)) self::rejectValue($key, 'forbidden by not_in');
            } elseif (!self::valuesEqual($actual, $expected['not_in'])) self::rejectValue($key, 'mutant killed');
        }
        if (array_key_exists('approx', $expected)) {
            $at = array_key_exists('abs_tol', $expected) && self::isFiniteNum($expected['abs_tol']) ? (float)$expected['abs_tol'] : 0.0;
            $rt = array_key_exists('rel_tol', $expected) && self::isFiniteNum($expected['rel_tol']) ? (float)$expected['rel_tol'] : 0.0;
            if (!self::isFiniteNum($actual) || !self::isFiniteNum($expected['approx']) || (!array_key_exists('abs_tol', $expected) && !array_key_exists('rel_tol', $expected)) || $at < 0.0 || $rt < 0.0) self::rejectValue($key, 'invalid approx');
            $ap = (float)$expected['approx'];
            if (abs((float)$actual - $ap) > $at + $rt * abs($ap)) self::rejectValue($key, 'outside approx');
        }
        if (!$series && array_key_exists('min', $expected) && (!self::isFiniteNum($actual) || !self::isFiniteNum($expected['min']) || (float)$actual + 1e-9 < (float)$expected['min'])) self::rejectValue($key, '< min');
        if (!$series && array_key_exists('max', $expected) && (!self::isFiniteNum($actual) || !self::isFiniteNum($expected['max']) || (float)$actual - 1e-9 > (float)$expected['max'])) self::rejectValue($key, '> max');
        if (array_key_exists('len', $expected) && (!is_int($expected['len']) || $expected['len'] < 0 || $len !== $expected['len'])) self::rejectValue($key, 'len mismatch');
        if (array_key_exists('min_len', $expected) && (!is_int($expected['min_len']) || $expected['min_len'] < 0 || $len < 0 || $len < $expected['min_len'])) self::rejectValue($key, '< min_len');
        if (array_key_exists('max_len', $expected) && (!is_int($expected['max_len']) || $expected['max_len'] < 0 || $len < 0 || $len > $expected['max_len'])) self::rejectValue($key, '> max_len');
        if (array_key_exists('non_empty', $expected) && (!is_bool($expected['non_empty']) || $len < 0 || ($expected['non_empty'] ? $len <= 0 : $len !== 0))) self::rejectValue($key, 'non_empty violation');
        if (array_key_exists('prefix', $expected) && (!is_string($expected['prefix']) || !is_string($actual) || !str_starts_with($actual, $expected['prefix']))) self::rejectValue($key, 'prefix violation');
        if (array_key_exists('suffix', $expected) && (!is_string($expected['suffix']) || !is_string($actual) || !str_ends_with($actual, $expected['suffix']))) self::rejectValue($key, 'suffix violation');
        if (array_key_exists('contains', $expected)) {
            $ce = $expected['contains'];
            $reqs = is_array($ce) && array_is_list($ce) ? $ce : [$ce];
            $ok = is_string($actual) ? (is_string($ce) ? str_contains($actual, $ce) : (is_array($ce) && array_is_list($ce) && array_reduce($ce, fn($a, $s) => $a && is_string($s) && str_contains($actual, $s), true)))
                : (is_array($actual) && array_is_list($actual) && array_reduce($reqs, fn($a, $r) => $a && array_reduce($actual, fn($f, $it) => $f || self::valuesEqual($it, $r), false), true));
            if (!$ok) self::rejectValue($key, 'contains violation');
        }
        if (array_key_exists('forbid_keys', $expected)) {
            if (!is_array($actual) || (array_is_list($actual) && !empty($actual))) self::rejectValue($key, 'expected object');
            $isRoot = ($actual === $observed);
            if (is_array($expected['forbid_keys'])) {
                foreach ($expected['forbid_keys'] as $fk) if (self::hasKeyRecursive($actual, (string)$fk, $isRoot)) self::rejectValue($key, "forbidden key {$fk}");
            } elseif (!is_string($expected['forbid_keys']) || !self::hasKeyRecursive($actual, $expected['forbid_keys'], $isRoot)) self::rejectValue($key, 'forbid_keys violation');
        }
        if (array_key_exists('allowed_keys', $expected)) {
            if (!is_array($actual) || !is_array($expected['allowed_keys'])) self::rejectValue($key, 'expected object');
            foreach (array_keys($actual) as $ak) {
                if (!((string)$ak === '_frame' && is_array($actual[$ak])) && !in_array((string)$ak, $expected['allowed_keys'], true)) self::rejectValue($key, "key {$ak} not allowed");
            }
        }
        $tol = $expected['abs_tol'] ?? 1e-9;
        foreach (['le_field', 'ge_field', 'eq_field'] as $op) {
            if (!array_key_exists($op, $expected)) continue;
            [$found, $peer] = self::resolvePeer($observed, $projThen, $expected[$op], $whenEnv);
            $ok = $found && ($op === 'eq_field' ? self::valuesEqual($actual, $peer) : (self::isFiniteNum($actual) && self::isFiniteNum($peer) && ($op === 'le_field' ? $actual - $tol <= $peer : $actual + $tol >= $peer)));
            if (!$ok) self::rejectValue($key, "{$op} violation");
        }
        foreach (['sum_fields', 'balance_fields'] as $op) {
            if (!array_key_exists($op, $expected)) continue;
            $expr = $expected[$op];
            if (!is_array($expr) || !self::isFiniteNum($actual) || ($op === 'sum_fields' && count($expr) < 2)) self::rejectValue($key, "invalid {$op}");
            $sides = $op === 'sum_fields' ? ['add' => $expr] : $expr;
            $total = 0.0; $mag = 0.0;
            foreach (['add' => 1, 'sub' => -1] as $side => $sign) {
                foreach (($sides[$side] ?? []) as $ref) {
                    [$found, $peer] = self::resolvePeer($observed, $projThen, $ref, $whenEnv);
                    if (!$found || !self::isFiniteNum($peer)) self::rejectValue($key, "missing peer {$ref}");
                    $total += $sign * $peer; $mag += abs((float)$peer);
                }
            }
            $pTol = (array_key_exists('abs_tol', $expected) || array_key_exists('rel_tol', $expected))
                ? ((float)($expected['abs_tol'] ?? 0.0) + (float)($expected['rel_tol'] ?? 0.0) * $mag) : 1e-9;
            if (!is_finite($total) || abs($actual - $total) > $pTol) self::rejectValue($key, "{$op} violation");
        }
        if ($series) {
            if (!is_array($actual) || !$actual || ((array_key_exists('monotonic', $expected) || array_key_exists('step_max_delta', $expected)) && !array_is_list($actual))) self::rejectValue($key, 'bad sequence');
            $vals = array_values($actual);
            foreach ($vals as $i => $v) {
                if (!self::isFiniteNum($v) || (array_key_exists('min', $expected) && $v + $tol < $expected['min']) || (array_key_exists('max', $expected) && $v - $tol > $expected['max'])) self::rejectValue($key, 'sequence bounds');
                if ($i === 0) continue;
                $prev = $vals[$i - 1];
                if (array_key_exists('monotonic', $expected) && !match ($expected['monotonic']) { 'non_decreasing' => $prev - $tol <= $v, 'non_increasing' => $prev + $tol >= $v, 'strictly_increasing' => $prev + $tol < $v, 'strictly_decreasing' => $prev - $tol > $v, default => false }) self::rejectValue($key, 'monotonic violation');
                if (array_key_exists('step_max_delta', $expected) && (!self::isFiniteNum($expected['step_max_delta']) || $expected['step_max_delta'] <= 0 || abs($v - $prev) > $expected['step_max_delta'] + $tol)) self::rejectValue($key, 'step_max_delta violation');
            }
            if (array_key_exists('sum_total', $expected)) {
                $tot = array_sum($vals);
                $b = is_array($expected['sum_total']) ? $expected['sum_total'] : ['eq' => $expected['sum_total']];
                if (!is_finite((float)$tot) || !$b) self::rejectValue($key, 'invalid sum_total');
                foreach ($b as $op => $bnd) if (!self::isFiniteNum($bnd) || !match ($op) { 'eq' => abs($tot - $bnd) <= $tol, 'min' => $tot + $tol >= $bnd, 'max' => $tot - $tol <= $bnd, default => false }) self::rejectValue($key, 'sum_total violation');
            }
        }
    }

    private static function resolvePeer(array $observed, array $projThen, mixed $ref, array $whenEnv): array
    {
        if (!is_string($ref) || $ref === '') return [false, null];
        if (str_starts_with($ref, 'when.')) {
            if (array_key_exists($ref, $observed)) return [true, $observed[$ref]];
            $inputs = array_replace($whenEnv, $observed['_when_env'] ?? [], $observed['before'] ?? [], $observed['when'] ?? []);
            $k = substr($ref, 5);
            return [array_key_exists($k, $inputs), $inputs[$k] ?? null];
        }
        if (str_starts_with($ref, 'then.')) $ref = substr($ref, 5);
        return self::resolvePointer($observed, $projThen[$ref] ?? (str_starts_with($ref, '/') ? $ref : '/' . str_replace(['~', '/'], ['~0', '~1'], $ref)));
    }

    private static function verifySinglePhpFrame(string $res, mixed $obs, bool $isAmbient): void
    {
        $checked = false;
        $lbl = $isAmbient ? "undeclared write on perimeter resource \"{$res}\"" : "frame.violation:{$res}";
        if (is_int($obs) && $obs >= 0) {
            if ($obs > 0) self::reject("{$lbl}: expected 0 writes, observed {$obs}");
            return;
        }
        if (is_array($obs) && !array_is_list($obs)) {
            foreach (['writes', 'operations', 'events'] as $wk) {
                if (!array_key_exists($wk, $obs)) continue;
                $wv = $obs[$wk];
                if ((is_int($wv) && $wv >= 0) || (is_array($wv) && array_is_list($wv))) {
                    $checked = true;
                    if ((is_int($wv) ? $wv : count($wv)) > 0) self::reject("{$lbl}: expected 0 writes");
                } else self::reject("frame.invalid:{$res}: {$wk} must be a non-negative integer");
            }
            if (array_key_exists('before', $obs) && array_key_exists('after', $obs)) {
                $checked = true;
                if (!self::valuesEqual($obs['before'], $obs['after'])) self::reject("{$lbl}: snapshots differ");
            }
        }
        if (!$checked) self::reject("frame.invalid:{$res}: missing writes or snapshots");
    }

    public static function checkFrame(array $contractView, string $caseId, array $frames, array &$readKeys): void
    {
        $scopeWrites = $contractView['scope']['writes'] ?? [];
        $caseDef = $contractView['cases'][$caseId] ?? [];
        $hasCw = array_key_exists('writes', $caseDef) && is_array($caseDef['writes']);
        $allowed = $hasCw ? $caseDef['writes'] : $scopeWrites;
        $checked = [];
        if ($hasCw) {
            foreach ($scopeWrites as $res) {
                $base = explode('#', (string)$res)[0];
                if (!in_array($res, $allowed, true) && !in_array($base, $allowed, true)) {
                    $checked[] = (string)$res;
                    $checked[] = $base;
                    if (!array_key_exists($res, $frames) && !array_key_exists($base, $frames)) continue;
                    $obs = array_key_exists($res, $frames) ? $frames[$res] : $frames[$base];
                    $hasM = is_array($obs) && !array_is_list($obs) && (array_key_exists('writes', $obs) || array_key_exists('operations', $obs) || array_key_exists('events', $obs) || (array_key_exists('before', $obs) && array_key_exists('after', $obs)));
                    if ($hasM) self::verifySinglePhpFrame((string)$res, $obs, false);
                    if (is_array($obs) && !array_is_list($obs) && ($obs['observed'] ?? null) === false) continue;
                    if (!$hasM) self::verifySinglePhpFrame((string)$res, $obs, false);
                    $readKeys[] = "@frame:{$res}";
                } else $readKeys[] = "@frame:{$res}";
            }
        }
        foreach ($frames as $fk => $fObs) {
            $base = explode('#', (string)$fk)[0];
            if (!in_array((string)$fk, $checked, true) && !in_array((string)$fk, $allowed, true) && !in_array($base, $allowed, true)) self::verifySinglePhpFrame((string)$fk, $fObs, true);
        }
    }

    private static function checkField(array $obs, string $k, string $ptr, mixed $exp, array $pp, array $we): void
    {
        [$ok, $act] = self::resolvePointer($obs, $ptr);
        if (!$ok && array_key_exists($k, $obs)) [$ok, $act] = [true, $obs[$k]];
        if (!$ok && is_array($exp) && (isset($exp['forbid_keys']) || isset($exp['allowed_keys']))) [$ok, $act] = [true, $obs];
        self::checkValue($k, $act, $exp, $ok, $obs, $pp, $we);
    }

    public static function runPlanCase(array $planDoc, string $caseId, array $observed, array $frames = []): array
    {
        $pc = $planDoc['cases'][$caseId] ?? null;
        if (!is_array($pc)) self::reject("unknown case {$caseId}");
        $readKeys = [];
        foreach (($pc['clauses'] ?? []) as $cl) {
            $pred = (string)($cl['pred'] ?? '');
            $ptr = (string)($cl['pointer'] ?? "/{$pred}");
            if (!isset($cl['rel']) || !is_array($cl['rel'])) self::reject("missing precompiled rel in drift.bridge-plan/2 clause {$pred}");
            $exp = $cl['rel'];
            $peerPtrs = [];
            foreach (($cl['peer_pointers'] ?? []) as $pk => $pv) {
                $peerPtrs[(string)$pk] = (string)$pv;
                if (str_starts_with((string)$pk, 'then.')) $peerPtrs[substr((string)$pk, 5)] = (string)$pv;
            }
            $whenEnv = array_replace($pc['when'] ?? [], $cl['when_peers'] ?? []);
            self::checkField($observed, $pred, $ptr, $exp, $peerPtrs, $whenEnv);
            if (str_starts_with((string)($cl['clause'] ?? ''), 'then.')) $readKeys[] = $pred;
        }
        $sw = $planDoc['scope_writes'] ?? [];
        $enforces = ($pc['enforces_frame'] ?? false) === true;
        self::checkFrame(['scope' => ['writes' => $sw], 'cases' => [$caseId => $enforces ? ['writes' => $pc['permitted_writes'] ?? []] : []]], $caseId, $frames, $readKeys);
        $reqFrames = $enforces ? array_map(fn($r) => "@frame:{$r}", $sw) : [];
        $verified = array_reduce($reqFrames, fn($ok, $k) => $ok && in_array((string)$k, $readKeys, true), true);
        return ['verified' => $verified, 'read' => array_values(array_unique($readKeys))];
    }

    public static function runProjectionChecks(array $planDoc, string $caseId, array $observed, array $frames = []): array
    {
        $schema = (string)($planDoc['schema'] ?? '');
        if ($schema !== 'drift.bridge-plan/2') self::reject("unsupported bridge-plan schema {$schema} (expected drift.bridge-plan/2)");
        return self::runPlanCase($planDoc, $caseId, $observed, $frames);
    }

    public static function replayCounterexamples(array $contractView, string $caseId, array $fixtures, callable $runner, array $frames = []): int
    {
        $cid = (string)($contractView['id'] ?? '');
        $count = 0;
        foreach ($fixtures as $fx) {
            if (($fx['contract'] ?? '') === $cid && ($fx['case'] ?? '') === $caseId) {
                self::runProjectionChecks($contractView, $caseId, $runner($fx['witness']['when'] ?? []), $frames);
                $count++;
            }
        }
        return $count;
    }

    public static function emitProofShard(string $eventsPath, array $contractView, array $runs, array $phpInputs, array $envMeta = []): void
    {
        [$lines, $tests, $classes, $inputsMap] = [[], [], [], []];
        foreach ($runs as $r) {
            $testId = (string)$r['test'];
            $tests[] = $testId;
            $cls = explode('#', $testId)[0];
            if (!in_array($cls, $classes, true)) $classes[] = $cls;
            $inputsMap[$testId] = $phpInputs;
            $ev = ['contract' => (string)$contractView['id'], 'digest' => (string)$contractView['digest'], 'cases' => $r['cases'], 'level' => (string)($r['level'] ?? 'unit'), 'test' => $testId, 'outcome' => (string)$r['outcome']];
            if (!empty($r['read'])) $ev['read'] = $r['read'];
            if (($contractView['drift'] ?? '') === '0.3') { $ev['schema'] = '0.3'; $ev['capabilities'] = ['rel-keys-guard/1', 'rel-peer-sum/1', 'rel-tol/1']; }
            $lines[] = json_encode($ev, JSON_UNESCAPED_SLASHES);
        }
        file_put_contents($eventsPath, implode("\n", $lines) . "\n");
        $meta = ['version' => 1, 'classes' => $classes, 'tests' => $tests, 'inputs' => $inputsMap, 'env' => array_merge(['toolchain' => self::BRIDGE_RUNTIME_BASELINE, 'deps' => 'composer-lock-0', 'config' => 'phpunit-1', 'runner' => 'phpunit', 'drift' => '0.12.2', 'adapter' => self::VERSION, 'policy' => 'core@1'], $envMeta)];
        file_put_contents((string)preg_replace('/\.jsonl$/', '.meta.json', $eventsPath), json_encode($meta, JSON_UNESCAPED_SLASHES) . "\n");
    }
}
