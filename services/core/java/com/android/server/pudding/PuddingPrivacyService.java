/*
 * Copyright (C) 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

package com.android.server.pudding;

import android.Manifest;
import android.app.AppOpsManager;
import android.app.IPuddingPrivacyManager;
import android.app.PuddingPrivacyManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Binder;
import android.os.Build;
import android.os.Process;
import android.os.ResultReceiver;
import android.os.ShellCallback;
import android.os.ShellCommand;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.provider.Settings;
import android.util.ArraySet;
import android.util.Slog;

import com.android.server.SystemService;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.FileDescriptor;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Set;

/** Signer-bound, per-user privacy policies for the pudding China product. */
public final class PuddingPrivacyService extends SystemService {
    private static final String TAG = "PuddingPrivacyService";
    private static final String POLICIES_KEY = "pudding_privacy_policies_v1";
    private static final String SEED_KEY = "pudding_privacy_seed_v1";
    private static final String IDENTITY_DISABLED_KEY = "pudding_identity_compat_disabled_packages";
    private static final String DEFAULTS_APPLIED_KEY = "pudding_privacy_defaults_v1_applied";
    private static final String WALLET_VARIANT_PROPERTY = "ro.pudding.wallet.variant";
    private static final String WALLET_ENABLED_PROPERTY = "persist.sys.pudding.wallet.enabled";
    private static final String WALLET_VARIANT = "stock-nfc-shared-uid-experimental";

    private static final Set<String> PROTECTED_PACKAGES =
            Set.of(
                    "android",
                    "com.android.permissioncontroller",
                    "com.android.phone",
                    "com.android.providers.settings",
                    "com.android.settings",
                    "com.android.systemui",
                    "org.lineageos.pudding.privacy");

    private static final Set<String> WALLET_PACKAGES =
            Set.of(
                    "com.mipay.wallet",
                    "com.miui.nextpay",
                    "com.miui.tsmclient",
                    "com.unionpay.tsmservice.mi",
                    "com.xiaomi.account",
                    "com.xiaomi.payment",
                    "com.xiaomi.xmsf");

    private static final DefaultPolicy[] RECOMMENDED_DEFAULTS = {
        new DefaultPolicy(
                "com.android.camera",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.android.camera",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.gallery",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_APPROXIMATE),
        new DefaultPolicy(
                "com.miui.gallery",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.gallery",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.home",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.home",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.home",
                PuddingPrivacyManager.GROUP_CALENDAR,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.home",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.weather2",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_APPROXIMATE),
        new DefaultPolicy(
                "com.miui.weather2",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.miui.weather2",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.market",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.market",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.market",
                PuddingPrivacyManager.GROUP_CALENDAR,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.market",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_PSEUDONYM),
        new DefaultPolicy(
                "com.xiaomi.account",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_APPROXIMATE),
        new DefaultPolicy(
                "com.xiaomi.account",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.account",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_PSEUDONYM),
        new DefaultPolicy(
                "com.xiaomi.scanner",
                PuddingPrivacyManager.GROUP_LOCATION,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.scanner",
                PuddingPrivacyManager.GROUP_CONTACTS,
                PuddingPrivacyManager.MODE_EMPTY),
        new DefaultPolicy(
                "com.xiaomi.scanner",
                PuddingPrivacyManager.GROUP_PHONE,
                PuddingPrivacyManager.MODE_EMPTY),
    };

    private final Object mLock = new Object();
    private final AppOpsManager mAppOps;
    private final PackageManager mPackageManager;

    public PuddingPrivacyService(Context context) {
        super(context);
        mAppOps = context.getSystemService(AppOpsManager.class);
        mPackageManager = context.getPackageManager();
    }

    @Override
    public void onStart() {
        publishBinderService(PuddingPrivacyManager.SERVICE_NAME, new BinderService());
        if (isWalletSupportedInternal()) {
            try {
                setWalletEnabledInternal(isWalletEnabledInternal());
            } catch (RuntimeException error) {
                Slog.e(TAG, "Wallet startup validation failed; forcing the stack off", error);
                setWalletEnabledInternal(false);
            }
        }
    }

    private final class BinderService extends IPuddingPrivacyManager.Stub {
        @Override
        public int getMode(String packageName, int userId, int group) {
            enforceQueryCaller(packageName, userId);
            validateGroup(group);
            synchronized (mLock) {
                JSONObject root = readPolicies(userId);
                JSONObject record = validRecord(root, packageName, userId);
                if (record == null) return PuddingPrivacyManager.MODE_REAL;
                return record.optJSONObject("modes") == null
                        ? PuddingPrivacyManager.MODE_REAL
                        : record.optJSONObject("modes")
                                .optInt(Integer.toString(group), PuddingPrivacyManager.MODE_REAL);
            }
        }

        @Override
        public String getPseudonym(String packageName, int userId, int kind, int index) {
            enforceQueryCaller(packageName, userId);
            if (getMode(packageName, userId, PuddingPrivacyManager.GROUP_PHONE)
                    != PuddingPrivacyManager.MODE_PSEUDONYM) {
                return null;
            }
            synchronized (mLock) {
                String signer = signingDigest(packageName, userId);
                byte[] digest =
                        digest(
                                seed(userId),
                                packageName,
                                signer,
                                Integer.toString(kind),
                                Integer.toString(index));
                switch (kind) {
                    case PuddingPrivacyManager.PHONE_DEVICE_ID:
                    case PuddingPrivacyManager.PHONE_IMEI:
                        return imei(digest);
                    case PuddingPrivacyManager.PHONE_ICCID:
                        return withLuhn("89860" + digits(digest, 14));
                    case PuddingPrivacyManager.PHONE_IMSI:
                        return "46000" + digits(digest, 10);
                    case PuddingPrivacyManager.PHONE_NUMBER:
                        return "+861" + digits(digest, 10);
                    default:
                        throw new IllegalArgumentException("Unknown phone pseudonym kind " + kind);
                }
            }
        }

        @Override
        public double[] getFixedLocation(String packageName, int userId) {
            enforceQueryCaller(packageName, userId);
            if (getMode(packageName, userId, PuddingPrivacyManager.GROUP_LOCATION)
                    != PuddingPrivacyManager.MODE_FIXED) {
                return null;
            }
            synchronized (mLock) {
                JSONObject record = validRecord(readPolicies(userId), packageName, userId);
                return record == null
                        ? null
                        : new double[] {
                            record.optDouble("latitude", Double.NaN),
                            record.optDouble("longitude", Double.NaN)
                        };
            }
        }

        @Override
        public void setPolicy(
                String packageName,
                int userId,
                int group,
                int mode,
                double latitude,
                double longitude) {
            enforceManageCaller(userId);
            validatePolicy(group, mode, latitude, longitude);
            PackageInfo info = packageInfo(packageName, userId);
            ApplicationInfo app = info.applicationInfo;
            if (PROTECTED_PACKAGES.contains(packageName)
                    || app == null
                    || app.uid < Process.FIRST_APPLICATION_UID
                    || app.uid == Process.NFC_UID) {
                throw new SecurityException("Protected system or shared UID package");
            }
            synchronized (mLock) {
                JSONObject root = readPolicies(userId);
                JSONObject record = root.optJSONObject(packageName);
                if (record == null) record = new JSONObject();
                JSONObject modes = record.optJSONObject("modes");
                if (modes == null) modes = new JSONObject();
                try {
                    record.put("signer", signingDigest(info));
                    snapshotOriginalAccess(record, info, group);
                    modes.put(Integer.toString(group), mode);
                    record.put("modes", modes);
                    if (group == PuddingPrivacyManager.GROUP_LOCATION
                            && mode == PuddingPrivacyManager.MODE_FIXED) {
                        record.put("latitude", latitude);
                        record.put("longitude", longitude);
                    }
                    root.put(packageName, record);
                } catch (JSONException impossible) {
                    throw new IllegalStateException(impossible);
                }
                writePolicies(userId, root);
            }
            applyAppOps(packageName, userId, group, mode);
        }

        @Override
        public void resetPolicy(String packageName, int userId) {
            enforceManageCaller(userId);
            JSONObject record;
            synchronized (mLock) {
                JSONObject root = readPolicies(userId);
                record = validRecord(root, packageName, userId);
                root.remove(packageName);
                writePolicies(userId, root);
            }
            if (record == null) {
                resetAppOps(packageName, userId);
            } else {
                restoreOriginalAccess(packageName, userId, record);
            }
        }

        @Override
        public void setIdentityCompatibilityEnabled(
                String packageName, int userId, boolean enabled) {
            enforceManageCaller(userId);
            packageInfo(packageName, userId);
            long token = Binder.clearCallingIdentity();
            try {
                String current =
                        Settings.Secure.getStringForUser(
                                getContext().getContentResolver(), IDENTITY_DISABLED_KEY, userId);
                ArraySet<String> disabled = new ArraySet<>();
                if (current != null) {
                    for (String entry : current.split(";")) {
                        if (!entry.isEmpty()) disabled.add(entry);
                    }
                }
                if (enabled) disabled.remove(packageName);
                else disabled.add(packageName);
                Settings.Secure.putStringForUser(
                        getContext().getContentResolver(), IDENTITY_DISABLED_KEY,
                        String.join(";", disabled), userId);
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public void applyRecommendedDefaults(int userId) {
            enforceManageCaller(userId);
            ArraySet<String> applied = new ArraySet<>();
            long token = Binder.clearCallingIdentity();
            try {
                String current =
                        Settings.Secure.getStringForUser(
                                getContext().getContentResolver(), DEFAULTS_APPLIED_KEY, userId);
                if (current != null) {
                    for (String entry : current.split(";")) {
                        if (!entry.isEmpty()) applied.add(entry);
                    }
                }
            } finally {
                Binder.restoreCallingIdentity(token);
            }
            for (DefaultPolicy policy : RECOMMENDED_DEFAULTS) {
                String marker = policy.packageName + ":" + policy.group;
                if (applied.contains(marker)) continue;
                try {
                    setPolicy(
                            policy.packageName,
                            userId,
                            policy.group,
                            policy.mode,
                            Double.NaN,
                            Double.NaN);
                    applied.add(marker);
                } catch (IllegalArgumentException | SecurityException unsupported) {
                    // Removable applications may be absent, and shared system UIDs
                    // cannot safely receive package-scoped AppOps changes.
                    Slog.w(TAG, "Skipped recommended policy for " + marker, unsupported);
                }
            }
            token = Binder.clearCallingIdentity();
            try {
                Settings.Secure.putStringForUser(
                        getContext().getContentResolver(),
                        DEFAULTS_APPLIED_KEY,
                        String.join(";", applied),
                        userId);
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public boolean isWalletSupported() {
            return isWalletSupportedInternal();
        }

        @Override
        public boolean isWalletEnabled() {
            return isWalletEnabledInternal();
        }

        @Override
        public void setWalletEnabled(boolean enabled) {
            enforceManagePermission();
            if (UserHandle.getUserId(Binder.getCallingUid()) != UserHandle.USER_SYSTEM) {
                throw new SecurityException("Only the owner may control the wallet stack");
            }
            if (!isWalletSupportedInternal()) {
                throw new UnsupportedOperationException("Wallet components are not installed");
            }
            long token = Binder.clearCallingIdentity();
            try {
                setWalletEnabledInternal(enabled);
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public void onShellCommand(
                FileDescriptor in,
                FileDescriptor out,
                FileDescriptor err,
                String[] args,
                ShellCallback callback,
                ResultReceiver resultReceiver) {
            int uid = Binder.getCallingUid();
            if (uid != Process.ROOT_UID && uid != Process.SHELL_UID) {
                resultReceiver.send(-1, null);
                throw new SecurityException("Shell commands are only callable by ADB");
            }
            new PuddingShellCommand().exec(this, in, out, err, args, callback, resultReceiver);
        }
    }

    private final class PuddingShellCommand extends ShellCommand {
        @Override
        public int onCommand(String command) {
            if (command == null) return handleDefaultCommands(null);
            if (!Build.IS_DEBUGGABLE) {
                getErrPrintWriter().println("Wallet shell control is disabled on user builds.");
                return -1;
            }
            if (!"wallet".equals(command)) return handleDefaultCommands(command);
            String action = getNextArgRequired();
            switch (action) {
                case "status":
                    getOutPrintWriter().println(isWalletEnabledInternal() ? "enabled" : "disabled");
                    return 0;
                case "enable":
                case "disable":
                    if (!isWalletSupportedInternal()) {
                        getErrPrintWriter().println("Wallet components are not installed.");
                        return -1;
                    }
                    long token = Binder.clearCallingIdentity();
                    try {
                        setWalletEnabledInternal("enable".equals(action));
                    } finally {
                        Binder.restoreCallingIdentity(token);
                    }
                    return 0;
                default:
                    getErrPrintWriter().println("Expected wallet status|enable|disable.");
                    return -1;
            }
        }

        @Override
        public void onHelp() {
            getOutPrintWriter().println("  wallet status|enable|disable");
        }
    }

    private static boolean isWalletSupportedInternal() {
        return WALLET_VARIANT.equals(SystemProperties.get(WALLET_VARIANT_PROPERTY));
    }

    private static final class DefaultPolicy {
        final String packageName;
        final int group;
        final int mode;

        DefaultPolicy(String packageName, int group, int mode) {
            this.packageName = packageName;
            this.group = group;
            this.mode = mode;
        }
    }

    private static boolean isWalletEnabledInternal() {
        return isWalletSupportedInternal()
                && SystemProperties.getBoolean(WALLET_ENABLED_PROPERTY, false);
    }

    private void setWalletEnabledInternal(boolean enabled) {
        if (enabled) {
            verifyWalletPackagesInstalled();
            SystemProperties.set(WALLET_ENABLED_PROPERTY, "true");
            try {
                setWalletPackagesEnabled(true);
            } catch (RuntimeException error) {
                setWalletPackagesEnabled(false);
                SystemProperties.set(WALLET_ENABLED_PROPERTY, "false");
                throw error;
            }
        } else {
            setWalletPackagesEnabled(false);
            SystemProperties.set(WALLET_ENABLED_PROPERTY, "false");
        }
    }

    private void verifyWalletPackagesInstalled() {
        Context ownerContext = getContext().createContextAsUser(UserHandle.SYSTEM, 0);
        PackageManager packageManager = ownerContext.getPackageManager();
        for (String packageName : WALLET_PACKAGES) {
            try {
                packageManager.getApplicationInfo(
                        packageName, PackageManager.ApplicationInfoFlags.of(0));
            } catch (PackageManager.NameNotFoundException missing) {
                throw new IllegalStateException(
                        "Wallet package is absent: " + packageName, missing);
            }
        }
    }

    private void setWalletPackagesEnabled(boolean enabled) {
        Context ownerContext = getContext().createContextAsUser(UserHandle.SYSTEM, 0);
        PackageManager packageManager = ownerContext.getPackageManager();
        int state =
                enabled
                        ? PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
                        : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
        for (String packageName : WALLET_PACKAGES) {
            try {
                packageManager.setApplicationEnabledSetting(packageName, state, 0);
            } catch (IllegalArgumentException missing) {
                Slog.w(TAG, "Wallet package is absent: " + packageName);
            }
        }
    }

    private void enforceManagePermission() {
        getContext().enforceCallingOrSelfPermission(Manifest.permission.MANAGE_APP_OPS_MODES, TAG);
    }

    private void enforceManageCaller(int userId) {
        enforceManagePermission();
        int uid = Binder.getCallingUid();
        if (uid != Process.SYSTEM_UID && UserHandle.getUserId(uid) != userId) {
            throw new SecurityException("Cross-user privacy policy request");
        }
    }

    private void enforceQueryCaller(String packageName, int userId) {
        int uid = Binder.getCallingUid();
        if (uid == Process.SYSTEM_UID) {
            return;
        }
        if (UserHandle.getUserId(uid) != userId) {
            throw new SecurityException("Cross-user policy lookup");
        }
        if (getContext().checkCallingOrSelfPermission(Manifest.permission.MANAGE_APP_OPS_MODES)
                == PackageManager.PERMISSION_GRANTED) {
            return;
        }
        mAppOps.checkPackage(uid, packageName);
    }

    private static void validateGroup(int group) {
        if (group < PuddingPrivacyManager.GROUP_CONTACTS
                || group > PuddingPrivacyManager.GROUP_SMS) {
            throw new IllegalArgumentException("Unknown privacy group " + group);
        }
    }

    private static void validatePolicy(int group, int mode, double latitude, double longitude) {
        validateGroup(group);
        boolean valid;
        switch (group) {
            case PuddingPrivacyManager.GROUP_CONTACTS:
            case PuddingPrivacyManager.GROUP_CALENDAR:
            case PuddingPrivacyManager.GROUP_SMS:
                valid =
                        mode == PuddingPrivacyManager.MODE_REAL
                                || mode == PuddingPrivacyManager.MODE_EMPTY
                                || mode == PuddingPrivacyManager.MODE_DENY;
                break;
            case PuddingPrivacyManager.GROUP_LOCATION:
                valid =
                        mode >= PuddingPrivacyManager.MODE_REAL
                                && mode <= PuddingPrivacyManager.MODE_FIXED;
                if (mode == PuddingPrivacyManager.MODE_FIXED
                        && (!Double.isFinite(latitude)
                                || latitude < -90
                                || latitude > 90
                                || !Double.isFinite(longitude)
                                || longitude < -180
                                || longitude > 180)) {
                    valid = false;
                }
                break;
            case PuddingPrivacyManager.GROUP_PHONE:
                valid =
                        mode == PuddingPrivacyManager.MODE_REAL
                                || mode == PuddingPrivacyManager.MODE_EMPTY
                                || mode == PuddingPrivacyManager.MODE_DENY
                                || mode == PuddingPrivacyManager.MODE_PSEUDONYM;
                break;
            case PuddingPrivacyManager.GROUP_CAMERA:
            case PuddingPrivacyManager.GROUP_MICROPHONE:
                valid =
                        mode == PuddingPrivacyManager.MODE_REAL
                                || mode == PuddingPrivacyManager.MODE_DENY;
                break;
            default:
                valid = false;
        }
        if (!valid) throw new IllegalArgumentException("Mode is unsafe for this data group");
    }

    private JSONObject validRecord(JSONObject root, String packageName, int userId) {
        JSONObject record = root.optJSONObject(packageName);
        if (record == null) return null;
        String expected = record.optString("signer", "");
        if (!hasSigningDigest(packageName, userId, expected)) {
            root.remove(packageName);
            writePolicies(userId, root);
            resetAppOps(packageName, userId);
            Slog.w(TAG, "Removed policy after signer change for " + packageName);
            return null;
        }
        return record;
    }

    private PackageInfo packageInfo(String packageName, int userId) {
        long token = Binder.clearCallingIdentity();
        try {
            return getContext()
                    .createContextAsUser(UserHandle.of(userId), 0)
                    .getPackageManager()
                    .getPackageInfo(
                            packageName,
                            PackageManager.GET_SIGNING_CERTIFICATES
                                    | PackageManager.GET_PERMISSIONS);
        } catch (PackageManager.NameNotFoundException error) {
            throw new IllegalArgumentException("Unknown package " + packageName, error);
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    private boolean hasSigningDigest(String packageName, int userId, String expected) {
        PackageInfo info;
        try {
            info = packageInfo(packageName, userId);
        } catch (IllegalArgumentException missing) {
            return false;
        }
        if (info.signingInfo == null || expected.isEmpty()) return false;
        Signature[] signatures =
                info.signingInfo.hasMultipleSigners()
                        ? info.signingInfo.getApkContentsSigners()
                        : info.signingInfo.getSigningCertificateHistory();
        if (signatures == null) return false;
        for (Signature signature : signatures) {
            if (expected.equals(digest(signature))) return true;
        }
        return false;
    }

    private static String signingDigest(PackageInfo info) {
        if (info.signingInfo == null) throw new SecurityException("Package has no signer");
        String best = null;
        Signature[] signatures =
                info.signingInfo.hasMultipleSigners()
                        ? info.signingInfo.getApkContentsSigners()
                        : info.signingInfo.getSigningCertificateHistory();
        for (Signature signature : signatures) {
            String current = digest(signature);
            if (best == null || current.compareTo(best) < 0) best = current;
        }
        return best == null ? "" : best;
    }

    private String signingDigest(String packageName, int userId) {
        return signingDigest(packageInfo(packageName, userId));
    }

    private static String digest(Signature signature) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()));
        } catch (Exception error) {
            throw new IllegalStateException(error);
        }
    }

    private JSONObject readPolicies(int userId) {
        long token = Binder.clearCallingIdentity();
        try {
            String value =
                    Settings.Secure.getStringForUser(
                            getContext().getContentResolver(), POLICIES_KEY, userId);
            return value == null || value.isEmpty() ? new JSONObject() : new JSONObject(value);
        } catch (JSONException malformed) {
            Slog.e(TAG, "Ignoring malformed privacy policy store", malformed);
            return new JSONObject();
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    private void writePolicies(int userId, JSONObject root) {
        long token = Binder.clearCallingIdentity();
        try {
            Settings.Secure.putStringForUser(
                    getContext().getContentResolver(), POLICIES_KEY, root.toString(), userId);
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    private String seed(int userId) {
        long token = Binder.clearCallingIdentity();
        try {
            String value =
                    Settings.Secure.getStringForUser(
                            getContext().getContentResolver(), SEED_KEY, userId);
            if (value != null && value.length() == 64) return value;
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            value = hex(random);
            Settings.Secure.putStringForUser(
                    getContext().getContentResolver(), SEED_KEY, value, userId);
            return value;
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    private static byte[] digest(String... values) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (String value : values) {
                byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
                digest.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
                digest.update(bytes);
            }
            return digest.digest();
        } catch (Exception error) {
            throw new IllegalStateException(error);
        }
    }

    private static String digits(byte[] digest, int count) {
        StringBuilder result = new StringBuilder(count);
        for (int i = 0; result.length() < count; i++) {
            int value = digest[i % digest.length] & 0xff;
            result.append((char) ('0' + value % 10));
        }
        return result.toString();
    }

    private static String imei(byte[] digest) {
        return withLuhn("35" + digits(digest, 12));
    }

    private static String withLuhn(String base) {
        int sum = 0;
        boolean doubleDigit = true;
        for (int i = base.length() - 1; i >= 0; i--) {
            int value = base.charAt(i) - '0';
            if (doubleDigit) {
                value *= 2;
                if (value > 9) value -= 9;
            }
            sum += value;
            doubleDigit = !doubleDigit;
        }
        return base + ((10 - sum % 10) % 10);
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format(Locale.ROOT, "%02x", value));
        return result.toString();
    }

    private void applyAppOps(String packageName, int userId, int group, int mode) {
        PackageInfo info = packageInfo(packageName, userId);
        ApplicationInfo app = info.applicationInfo;
        if (app == null) return;
        String[] permissions = permissionsForGroup(group);
        for (String permission : permissions) {
            String op = AppOpsManager.permissionToOp(permission);
            boolean filteredLocation =
                    group == PuddingPrivacyManager.GROUP_LOCATION
                            && mode == PuddingPrivacyManager.MODE_APPROXIMATE;
            boolean allowPermission =
                    mode == PuddingPrivacyManager.MODE_REAL
                            || (filteredLocation
                                    && Manifest.permission.ACCESS_COARSE_LOCATION.equals(
                                            permission));
            int appOpMode =
                    allowPermission ? AppOpsManager.MODE_ALLOWED : AppOpsManager.MODE_IGNORED;
            if (op != null) mAppOps.setMode(op, app.uid, packageName, appOpMode);
            try {
                if (allowPermission) {
                    mPackageManager.grantRuntimePermission(
                            packageName, permission, UserHandle.of(userId));
                } else {
                    mPackageManager.revokeRuntimePermission(
                            packageName, permission, UserHandle.of(userId));
                }
            } catch (IllegalArgumentException | SecurityException ignored) {
                // Some requested operations are not runtime permissions.
            }
        }
    }

    private void snapshotOriginalAccess(JSONObject record, PackageInfo info, int group)
            throws JSONException {
        String groupKey = Integer.toString(group);
        JSONObject permissionsByGroup = record.optJSONObject("originalPermissions");
        if (permissionsByGroup == null) permissionsByGroup = new JSONObject();
        JSONObject appOpsByGroup = record.optJSONObject("originalAppOps");
        if (appOpsByGroup == null) appOpsByGroup = new JSONObject();
        if (!permissionsByGroup.has(groupKey)) {
            JSONObject permissions = new JSONObject();
            for (String permission : permissionsForGroup(group)) {
                permissions.put(permission, isPermissionGranted(info, permission));
            }
            permissionsByGroup.put(groupKey, permissions);
        }
        if (!appOpsByGroup.has(groupKey)) {
            JSONObject appOps = new JSONObject();
            if (info.applicationInfo != null) {
                for (String permission : permissionsForGroup(group)) {
                    String op = AppOpsManager.permissionToOp(permission);
                    if (op != null && !appOps.has(op)) {
                        appOps.put(
                                op,
                                mAppOps.unsafeCheckOpNoThrow(
                                        op, info.applicationInfo.uid, info.packageName));
                    }
                }
            }
            appOpsByGroup.put(groupKey, appOps);
        }
        record.put("originalPermissions", permissionsByGroup);
        record.put("originalAppOps", appOpsByGroup);
    }

    private static boolean isPermissionGranted(PackageInfo info, String permission) {
        if (info.requestedPermissions == null || info.requestedPermissionsFlags == null) {
            return false;
        }
        for (int index = 0; index < info.requestedPermissions.length; index++) {
            if (permission.equals(info.requestedPermissions[index])) {
                return (info.requestedPermissionsFlags[index]
                                & PackageInfo.REQUESTED_PERMISSION_GRANTED)
                        != 0;
            }
        }
        return false;
    }

    private void restoreOriginalAccess(String packageName, int userId, JSONObject record) {
        PackageInfo info = packageInfo(packageName, userId);
        if (info.applicationInfo == null) return;
        JSONObject permissionsByGroup = record.optJSONObject("originalPermissions");
        JSONObject appOpsByGroup = record.optJSONObject("originalAppOps");
        for (int group = PuddingPrivacyManager.GROUP_CONTACTS;
                group <= PuddingPrivacyManager.GROUP_SMS;
                group++) {
            String groupKey = Integer.toString(group);
            JSONObject permissions =
                    permissionsByGroup == null ? null : permissionsByGroup.optJSONObject(groupKey);
            JSONObject appOps =
                    appOpsByGroup == null ? null : appOpsByGroup.optJSONObject(groupKey);
            for (String permission : permissionsForGroup(group)) {
                String op = AppOpsManager.permissionToOp(permission);
                if (op != null) {
                    int originalMode =
                            appOps != null && appOps.has(op)
                                    ? appOps.optInt(op, AppOpsManager.MODE_DEFAULT)
                                    : AppOpsManager.MODE_DEFAULT;
                    mAppOps.setMode(op, info.applicationInfo.uid, packageName, originalMode);
                }
                if (permissions == null || !permissions.has(permission)) continue;
                try {
                    if (permissions.optBoolean(permission, false)) {
                        mPackageManager.grantRuntimePermission(
                                packageName, permission, UserHandle.of(userId));
                    } else {
                        mPackageManager.revokeRuntimePermission(
                                packageName, permission, UserHandle.of(userId));
                    }
                } catch (IllegalArgumentException | SecurityException ignored) {
                    // The package may not request every permission represented by an AppOp.
                }
            }
        }
    }

    private void resetAppOps(String packageName, int userId) {
        PackageInfo info = packageInfo(packageName, userId);
        if (info.applicationInfo == null) return;
        for (int group = PuddingPrivacyManager.GROUP_CONTACTS;
                group <= PuddingPrivacyManager.GROUP_SMS;
                group++) {
            for (String permission : permissionsForGroup(group)) {
                String op = AppOpsManager.permissionToOp(permission);
                if (op != null) {
                    mAppOps.setMode(
                            op, info.applicationInfo.uid, packageName, AppOpsManager.MODE_DEFAULT);
                }
            }
        }
    }

    private static String[] permissionsForGroup(int group) {
        switch (group) {
            case PuddingPrivacyManager.GROUP_CONTACTS:
                return new String[] {
                    Manifest.permission.READ_CONTACTS, Manifest.permission.WRITE_CONTACTS
                };
            case PuddingPrivacyManager.GROUP_CALENDAR:
                return new String[] {
                    Manifest.permission.READ_CALENDAR, Manifest.permission.WRITE_CALENDAR
                };
            case PuddingPrivacyManager.GROUP_LOCATION:
                return new String[] {
                    Manifest.permission.ACCESS_COARSE_LOCATION,
                    Manifest.permission.ACCESS_FINE_LOCATION,
                    Manifest.permission.ACCESS_BACKGROUND_LOCATION
                };
            case PuddingPrivacyManager.GROUP_PHONE:
                return new String[] {
                    Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_PHONE_NUMBERS
                };
            case PuddingPrivacyManager.GROUP_CAMERA:
                return new String[] {Manifest.permission.CAMERA};
            case PuddingPrivacyManager.GROUP_MICROPHONE:
                return new String[] {Manifest.permission.RECORD_AUDIO};
            case PuddingPrivacyManager.GROUP_SMS:
                return new String[] {
                    Manifest.permission.READ_SMS,
                    Manifest.permission.RECEIVE_SMS,
                    Manifest.permission.SEND_SMS
                };
            default:
                throw new IllegalArgumentException("Unknown group " + group);
        }
    }
}
