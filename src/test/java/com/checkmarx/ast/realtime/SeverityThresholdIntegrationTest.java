package com.checkmarx.ast.realtime;

import com.checkmarx.ast.BaseTest;
import com.checkmarx.ast.asca.ScanDetail;
import com.checkmarx.ast.asca.ScanResult;
import com.checkmarx.ast.containersrealtime.ContainersRealtimeImage;
import com.checkmarx.ast.containersrealtime.ContainersRealtimeResults;
import com.checkmarx.ast.iacrealtime.IacRealtimeResults;
import com.checkmarx.ast.ossrealtime.OssRealtimeResults;
import com.checkmarx.ast.ossrealtime.OssRealtimeScanPackage;
import com.checkmarx.ast.secretsrealtime.SecretsRealtimeResults;
import com.checkmarx.ast.wrapper.CxException;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for the {@code --severity-threshold} flag on the Dev Assist realtime scans.
 * They run the real CLI and are skipped when the CLI at PATH_TO_EXECUTABLE predates the flag.
 */
class SeverityThresholdIntegrationTest extends BaseTest {

    private static final String OSS_MANIFEST = "src/test/resources/package.json";
    private static final String DOCKERFILE = "src/test/resources/Dockerfile";
    private static final String IAC_FILE = "src/test/resources/positive1.tf";
    private static final String ASCA_FILE = "src/test/resources/python-vul-file.py";
    private static final List<String> SEVERITY_ORDER = Arrays.asList("info", "low", "medium", "high", "critical");
    private static final List<String> ALWAYS_RETURNED_STATUSES = Arrays.asList("ok", "unknown", "malicious");

    private static Boolean cliSupportsSeverityThreshold;

    @TempDir
    Path tempDir;

    @BeforeEach
    void requireCliWithSeverityThreshold() throws Exception {
        if (cliSupportsSeverityThreshold == null) {
            try {
                wrapper.secretsRealtimeScan(ASCA_FILE, null, "not-a-level");
                cliSupportsSeverityThreshold = false;
            } catch (CxException e) {
                cliSupportsSeverityThreshold = !e.getMessage().contains("unknown flag");
            }
        }
        Assumptions.assumeTrue(cliSupportsSeverityThreshold, "CLI does not support --severity-threshold yet");
    }

    @Test
    @DisplayName("Invalid or multi-value threshold is rejected by the CLI for every realtime command")
    void invalidThreshold_isRejectedByCli() {
        String invalid = "critical,high";
        Map<String, Executable> scans = new LinkedHashMap<>();
        scans.put("asca", () -> wrapper.ScanAsca(ASCA_FILE, false, null, null, invalid));
        scans.put("oss-realtime", () -> wrapper.ossRealtimeScan(OSS_MANIFEST, null, invalid));
        scans.put("iac-realtime", () -> wrapper.iacRealtimeScan(IAC_FILE, "", null, invalid));
        scans.put("secrets-realtime", () -> wrapper.secretsRealtimeScan(ASCA_FILE, null, invalid));
        scans.put("containers-realtime", () -> wrapper.containersRealtimeScan(DOCKERFILE, null, invalid));

        scans.forEach((command, scan) -> {
            CxException e = assertThrows(CxException.class, scan, command);
            assertTrue(e.getMessage().contains("invalid severity-threshold value \"critical,high\""),
                    command + " should fail with the CLI validation message, got: " + e.getMessage());
        });
    }

    @Test
    @DisplayName("OSS: packages below the threshold are dropped, OK/Unknown/Malicious kept, vulnerabilities trimmed")
    void ossRealtimeScan_withThreshold_filtersPackagesAndVulnerabilities() throws Exception {
        OssRealtimeResults baseline = wrapper.ossRealtimeScan(OSS_MANIFEST, null);
        OssRealtimeResults filtered = wrapper.ossRealtimeScan(OSS_MANIFEST, null, "high");

        Assumptions.assumeTrue(baseline.getPackages().stream().anyMatch(p -> isSeverityBelow(p.getStatus(), "high")),
                "Fixture no longer has a package below High; cannot observe filtering");

        for (OssRealtimeScanPackage pkg : filtered.getPackages()) {
            assertFalse(isSeverityBelow(pkg.getStatus(), "high"), pkg.getPackageName() + " should have been dropped");
            pkg.getVulnerabilities().forEach(v -> assertFalse(isSeverityBelow(v.getSeverity(), "high"),
                    pkg.getPackageName() + " kept vulnerability " + v.getCve() + " below threshold"));
        }
        assertEquals(packageKeys(baseline, true), packageKeys(filtered, true),
                "OK/Unknown/Malicious packages must always be returned");
        assertTrue(filtered.getPackages().size() < baseline.getPackages().size());
    }

    @Test
    @DisplayName("Containers: images below the threshold are dropped, OK/Unknown/Malicious kept, vulnerabilities trimmed")
    void containersRealtimeScan_withThreshold_filtersImages() throws Exception {
        ContainersRealtimeResults baseline = wrapper.containersRealtimeScan(DOCKERFILE, null);
        ContainersRealtimeResults filtered = wrapper.containersRealtimeScan(DOCKERFILE, null, "critical");

        assertFalse(baseline.getImages().isEmpty(), "Fixture should yield images");
        for (ContainersRealtimeImage image : filtered.getImages()) {
            assertFalse(isSeverityBelow(image.getStatus(), "critical"), image.getImageName() + " should have been dropped");
            image.getVulnerabilities().forEach(v -> assertFalse(isSeverityBelow(v.getSeverity(), "critical"),
                    image.getImageName() + " kept vulnerability " + v.getCve() + " below threshold"));
        }
        assertEquals(imageKeys(baseline, true), imageKeys(filtered, true),
                "OK/Unknown/Malicious images must always be returned");
    }

    @Test
    @DisplayName("IaC: findings below the threshold are dropped")
    void iacRealtimeScan_withThreshold_dropsLowerFindings() throws Exception {
        String engine = firstRunningContainerEngine();
        IacRealtimeResults baseline = wrapper.iacRealtimeScan(IAC_FILE, engine, null);
        IacRealtimeResults filtered = wrapper.iacRealtimeScan(IAC_FILE, engine, null, "medium");

        List<String> expected = baseline.getResults().stream()
                .filter(r -> !isSeverityBelow(r.getSeverity(), "medium"))
                .map(IacRealtimeResults.Issue::getSimilarityId).sorted().collect(Collectors.toList());
        List<String> actual = filtered.getResults().stream()
                .map(IacRealtimeResults.Issue::getSimilarityId).sorted().collect(Collectors.toList());

        assertTrue(baseline.getResults().stream().anyMatch(r -> isSeverityBelow(r.getSeverity(), "medium")),
                "Fixture should contain findings below Medium");
        assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Secrets: findings below the threshold are dropped; blank threshold and old overload return everything")
    void secretsRealtimeScan_withThreshold_dropsLowerFindings() throws Exception {
        String file = writeSecretsFixture();

        SecretsRealtimeResults legacy = wrapper.secretsRealtimeScan(file, null);
        SecretsRealtimeResults blank = wrapper.secretsRealtimeScan(file, null, "   ");
        SecretsRealtimeResults filtered = wrapper.secretsRealtimeScan(file, null, " HIGH ");

        assertTrue(legacy.getSecrets().stream().anyMatch(s -> isSeverityBelow(s.getSeverity(), "high")),
                "Fixture should contain a secret below High");
        assertEquals(secretKeys(legacy.getSecrets()), secretKeys(blank.getSecrets()),
                "Blank threshold must behave like the existing overload");
        assertEquals(secretKeys(legacy.getSecrets().stream()
                        .filter(s -> !isSeverityBelow(s.getSeverity(), "high")).collect(Collectors.toList())),
                secretKeys(filtered.getSecrets()));
    }

    @Test
    @DisplayName("ASCA: findings below the threshold are dropped; blank threshold and old overload return everything")
    void scanAsca_withThreshold_dropsLowerFindings() throws Exception {
        ScanResult legacy = wrapper.ScanAsca(ASCA_FILE, false, null, null);
        ScanResult blank = wrapper.ScanAsca(ASCA_FILE, false, null, null, "");
        ScanResult critical = wrapper.ScanAsca(ASCA_FILE, false, null, null, "critical");

        assertNull(legacy.getError(), "ASCA baseline scan failed");
        assertFalse(legacy.getScanDetails().isEmpty(), "Fixture should yield ASCA findings");
        assertEquals(ascaKeys(legacy), ascaKeys(blank), "Blank threshold must behave like the existing overload");
        assertEquals(ascaKeys(legacy).stream().filter(k -> !isSeverityBelow(k.split("\\|")[0], "critical")).collect(Collectors.toList()),
                ascaKeys(critical));
    }

    // ---- helpers ----

    /** True when {@code severity} is a known level ranked below {@code threshold}; statuses like OK/Unknown are never below. */
    private static boolean isSeverityBelow(String severity, String threshold) {
        int rank = SEVERITY_ORDER.indexOf(String.valueOf(severity).trim().toLowerCase(Locale.ROOT));
        return rank >= 0 && rank < SEVERITY_ORDER.indexOf(threshold);
    }

    private static boolean isAlwaysReturned(String status) {
        return ALWAYS_RETURNED_STATUSES.contains(String.valueOf(status).trim().toLowerCase(Locale.ROOT));
    }

    private static Set<String> packageKeys(OssRealtimeResults results, boolean alwaysReturnedOnly) {
        return results.getPackages().stream()
                .filter(p -> !alwaysReturnedOnly || isAlwaysReturned(p.getStatus()))
                .map(p -> p.getPackageName() + "@" + p.getPackageVersion() + "|" + p.getStatus() + "|" + p.getVulnerabilities().size())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private static Set<String> imageKeys(ContainersRealtimeResults results, boolean alwaysReturnedOnly) {
        return results.getImages().stream()
                .filter(i -> !alwaysReturnedOnly || isAlwaysReturned(i.getStatus()))
                .map(i -> i.getImageName() + ":" + i.getImageTag() + "|" + i.getStatus() + "|" + i.getVulnerabilities().size())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private static List<String> secretKeys(List<SecretsRealtimeResults.Secret> secrets) {
        return secrets.stream().map(s -> s.getTitle() + "|" + s.getSeverity()).sorted().collect(Collectors.toList());
    }

    private static List<String> ascaKeys(ScanResult result) {
        List<ScanDetail> details = result.getScanDetails() == null ? Collections.emptyList() : result.getScanDetails();
        return details.stream().map(d -> d.getSeverity() + "|" + d.getRuleName() + "|" + d.getLine()).sorted().collect(Collectors.toList());
    }

    /** Pipelines run Docker; developer machines may only have Podman. */
    private String firstRunningContainerEngine() {
        for (String engine : Arrays.asList("docker", "podman")) {
            try {
                wrapper.iacRealtimeScan(IAC_FILE, engine, null);
                return engine;
            } catch (Exception e) {
                getLogger().info("IaC engine {} unavailable: {}", engine, e.getMessage());
            }
        }
        Assumptions.abort("Neither docker nor podman is running");
        return null;
    }

    /** Secrets are assembled at runtime so no secret-shaped literal is committed (avoids push protection). */
    private String writeSecretsFixture() throws Exception {
        String content = "github_token = \"ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\"\n"
                + "slack = \"xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx\"\n"
                + "AWS_KEY = \"AKIA" + "IOSFODNN7EXAMPLQ\"\n";
        Path file = tempDir.resolve("severity_threshold_secrets.py");
        Files.write(file, content.getBytes(StandardCharsets.UTF_8));
        return file.toString();
    }
}
