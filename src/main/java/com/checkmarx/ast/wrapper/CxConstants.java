package com.checkmarx.ast.wrapper;

public final class CxConstants {

    public static final String SOURCE = "-s";
    public static final String PROJECT_NAME = "--project-name";
    public static final String SCAN_TYPE = "--scan-type";
    public static final String SCAN_TYPES = "--scan-types";
    public static final String SCAN_RESUBMIT = "--resubmit";
    public static final String SAST_PRESET_NAME = "--sast-preset-name";
    public static final String FILE_FILTER = "--file-filter";
    public static final String BRANCH = "--branch";
    public static final String AGENT = "--agent";
    public static final String SAST = "sast";
    public static final String DEBUG = "--debug";
    public static final String SECRET_DETECTION = "scs";
    static final String CLIENT_ID = "--client-id";
    static final String CLIENT_SECRET = "--client-secret";
    static final String API_KEY = "--apikey";
    static final String TENANT = "--tenant";
    static final String BASE_URI = "--base-uri";
    static final String BASE_AUTH_URI = "--base-auth-uri";
    static final String CMD_AUTH = "auth";
    static final String SUB_CMD_VALIDATE = "validate";
    static final String CMD_PROJECT = "project";
    static final String SUB_CMD_BRANCHES = "branches";
    static final String CMD_SCAN = "scan";
    static final String SUB_CMD_SHOW = "show";
    static final String RESULTS_BFL_SUB_CMD = "bfl";
    static final String SUB_CMD_LIST = "list";
    static final String SUB_CMD_ASCA = "asca";
    static final String SUB_CMD_CREATE = "create";
    static final String SUB_CMD_CANCEL = "cancel";
    static final String CMD_TRIAGE = "triage";
    static final String SUB_CMD_UPDATE = "update";
    static final String SUB_CMD_GET_STATES = "get-states";
    static final String ALL_STATES_FLAG = "--all";
    static final String CMD_RESULT = "results";
    static final String FORMAT = "--format";
    static final String SCAN_INFO_FORMAT = "--scan-info-format";
    static final String FORMAT_JSON = "json";
    static final String FILTER = "--filter";
    static final String SCAN_ID = "--scan-id";
    static final String PROJECT_ID = "--project-id";
    static final String SIMILARITY_ID = "--similarity-id";
    static final String VULNERABILITY_IDENTIFIERS = "--vulnerability-identifiers";
    static final String QUERY_ID = "--query-id";
    static final String STATE = "--state";
    static final String COMMENT = "--comment";
    static final String SEVERITY = "--severity";
    static final String CUSTOM_STATE_ID = "--custom-state-id";
    static final String REPORT_FORMAT = "--report-format";
    static final String OUTPUT_NAME = "--output-name";
    static final String OUTPUT_PATH = "--output-path";
    static final String SUB_CMD_CODE_BASHING = "codebashing";
    static final String CWE_ID = "--cwe-id";
    static final String LANGUAGE = "--language";
    static final String VULNERABILITY_TYPE = "--vulnerability-type";
    static final String FILE = "--file";
    static final String FILE_SOURCE = "--file-source";
    static final String ASCA_LATEST_VERSION = "--asca-latest-version";
    static final String ADDITONAL_PARAMS = "--additional-params";
    static final String ENGINE = "--engine";
    static final String SUB_CMD_KICS_REALTIME = "kics-realtime";
    static final String SCA_REMEDIATION_PACKAGE_FILES = "--package-files";
    static final String SCA_REMEDIATION_PACKAGE = "--package";
    static final String SCA_REMEDIATION_PACKAGE_VERSION = "--package-version";
    static final String CMD_UTILS = "utils";
    static final String CMD_REMEDIATION = "remediation";
    static final String SUB_CMD_REMEDIATION_SCA = "sca";
    static final String SUB_CMD_REMEDIATION_KICS = "kics";
    static final String KICS_REMEDIATION_RESULTS_FILE = "--results-file";
    static final String KICS_REMEDIATION_KICS_FILE = "--kics-files";
    static final String KICS_REMEDIATION_SIMILARITY = "--similarity-ids";
    static final String SUB_CMD_LEARN_MORE = "learn-more";
    static final String SUB_CMD_TENANT = "tenant";
    static final String IDE_SCANS_KEY = "scan.config.plugins.ideScans";
    static final String AI_MCP_SERVER_KEY = "scan.config.plugins.aiMcpServer";
    static final String DEV_ASSIST_LICENSE_KEY = "scan.config.plugins.cxdevassist";
    static final String ONE_ASSIST_LICENSE_KEY = "scan.config.plugins.cxoneassist";
    static final String IGNORED_FILE_PATH = "--ignored-file-path";
    static final String SEVERITY_THRESHOLD = "--severity-threshold";
    static final String SUB_CMD_OSS_REALTIME = "oss-realtime";
    static final String SUB_CMD_IAC_REALTIME = "iac-realtime";
    static final String SUB_CMD_SECRETS_REALTIME = "secrets-realtime";
    static final String SUB_CMD_CONTAINERS_REALTIME = "containers-realtime";
    static final String SUB_CMD_MASK = "mask";
    static final String RESULT_FILE = "--result-file";
    static final String CMD_TELEMETRY = "telemetry";
    static final String SUB_CMD_TELEMETRY_AI = "ai";
    static final String AI_PROVIDER = "--ai-provider";
    static final String TYPE = "--type";
    static final String SUB_TYPE = "--sub-type";
    static final String PROBLEM_SEVERITY = "--problem-severity";
    static final String SCAN_TYPE_FLAG = "--scan-type";
    static final String STATUS = "--status";
    static final String TOTAL_COUNT = "--total-count";
    static final String STATUS_RESULT = "--status-result";
    static final String AGENT_VERSION = "--agent-version";
    static final String CX_PLUGIN_VERSION = "--cx-plugin-version";
    static final String PLUGIN_TYPE = "--plugin-type";
    static final String REPO_URL = "--repo-url";
    static final String API_VERSION = "--api-version";
    static final String EVENT_ATTRIBUTES = "--event-attributes";
    static final String DOCKER = "docker";
    static final String PODMAN = "podman";
    static final String PODMAN_FALLBACK_PATH = "/usr/local/bin/podman";
    static final String DOCKER_FALLBACK_PATH = "/usr/local/bin/docker";

    // Additional Docker fallback paths for macOS
    // These paths cover various Docker installation methods on macOS:
    // - Homebrew on Apple Silicon: /opt/homebrew/bin/docker
    // - Docker Desktop CLI tools: ~/.docker/bin/docker (resolved at runtime)
    // - Docker.app bundle: /Applications/Docker.app/Contents/Resources/bin/docker
    // - Rancher Desktop: ~/.rd/bin/docker (resolved at runtime)
    static final String DOCKER_HOMEBREW_PATH = "/opt/homebrew/bin/docker";
    static final String DOCKER_APP_PATH = "/Applications/Docker.app/Contents/Resources/bin/docker";
    static final String PODMAN_HOMEBREW_PATH = "/opt/homebrew/bin/podman";
}
