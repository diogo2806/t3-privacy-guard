package br.com.privacyguard.runtime.activity;

import java.util.regex.Pattern;

/** The tenant id is written into every activity event and into its chain hash, so its shape is fixed at startup. */
public final class TenantIds {
    public static final String DEFAULT = "default";
    private static final Pattern TENANT_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");

    private TenantIds() {}

    /** Blank means the default tenant; anything else must be 1-128 of letters, digits, ".", "_", ":" or "-". */
    public static String require(String configured) {
        if (configured == null || configured.isBlank()) return DEFAULT;
        String tenantId = configured.trim();
        if (!TENANT_ID.matcher(tenantId).matches()) {
            throw new IllegalStateException("GUARD_RUNTIME_TENANT_ID must be 1-128 characters of letters, digits, '.', '_', ':' or '-', starting with a letter or digit");
        }
        return tenantId;
    }
}
