/*
 * Copyright (C) 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

package android.app;

import android.annotation.Nullable;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.SystemProperties;
import android.provider.Settings;
import android.util.ArrayMap;
import android.util.Log;
import android.util.Xml;

import org.xmlpull.v1.XmlPullParser;

import java.io.File;
import java.io.FileInputStream;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Map;

/** Package-scoped compatibility identity for the private pudding China product. */
final class PuddingAppCompatibility {
    private static final String TAG = "PuddingAppCompat";
    private static final String CONFIG = "/product/etc/pudding/identity-compat.xml";
    private static final String DISABLED_SETTING = "pudding_identity_compat_disabled_packages";

    private PuddingAppCompatibility() {}

    static void apply(Context context, String packageName) {
        if (!SystemProperties.getBoolean("ro.pudding.identity_compat.enabled", false)
                || isDisabled(context, packageName)) {
            return;
        }
        try {
            Config config = Config.read(new File(CONFIG));
            PackageRule rule = config.packages.get(packageName);
            if (rule == null) return;
            String requiredSigner = config.signers.get(rule.signer);
            Profile profile = config.profiles.get(rule.profile);
            if (requiredSigner == null
                    || profile == null
                    || !hasSigningCertificate(context, packageName, requiredSigner)) {
                Log.w(TAG, "Ignoring unmatched compatibility rule for " + packageName);
                return;
            }

            SystemProperties.setPuddingAppCompatibility(profile.properties());

            setField(Build.class, "BRAND", profile.brand);
            setField(Build.class, "MANUFACTURER", profile.manufacturer);
            setField(Build.class, "MODEL", profile.model);
            setField(Build.class, "DEVICE", profile.device);
            setField(Build.class, "PRODUCT", profile.product);
            setField(Build.class, "ID", profile.buildId);
            setField(Build.class, "DISPLAY", profile.displayId);
            setField(Build.class, "FINGERPRINT", profile.fingerprint);
            setField(Build.class, "TYPE", profile.type);
            setField(Build.class, "TAGS", profile.tags);
            setField(Build.VERSION.class, "INCREMENTAL", profile.incremental);
            Log.i(TAG, "Applied signed pudding compatibility identity to " + packageName);
        } catch (Exception error) {
            Log.e(TAG, "Unable to apply compatibility identity to " + packageName, error);
        }
    }

    private static boolean isDisabled(Context context, String packageName) {
        String disabled = Settings.Secure.getString(context.getContentResolver(), DISABLED_SETTING);
        if (disabled == null || disabled.isEmpty()) return false;
        for (String entry : disabled.split(";")) {
            if (packageName.equals(entry)) return true;
        }
        return false;
    }

    private static boolean hasSigningCertificate(
            Context context, String packageName, String expected) throws Exception {
        PackageInfo info =
                context.getPackageManager()
                        .getPackageInfo(
                                packageName,
                                PackageManager.PackageInfoFlags.of(
                                        PackageManager.GET_SIGNING_CERTIFICATES));
        if (info.signingInfo == null) return false;
        Signature[] signatures =
                info.signingInfo.hasMultipleSigners()
                        ? info.signingInfo.getApkContentsSigners()
                        : info.signingInfo.getSigningCertificateHistory();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (Signature signature : signatures) {
            if (expected.equals(hex(digest.digest(signature.toByteArray())))) return true;
        }
        return false;
    }

    private static void setField(Class<?> target, String name, @Nullable String value) {
        if (value == null) return;
        try {
            Field field = target.getDeclaredField(name);
            field.setAccessible(true);
            field.set(null, value);
            field.setAccessible(false);
        } catch (ReflectiveOperationException | RuntimeException error) {
            Log.e(TAG, "Unable to set " + target.getSimpleName() + "." + name, error);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format(Locale.ROOT, "%02x", value));
        return result.toString();
    }

    private static final class Profile {
        String brand;
        String manufacturer;
        String model;
        String device;
        String product;
        String buildId;
        String displayId;
        String incremental;
        String fingerprint;
        String type;
        String tags;

        Map<String, String> properties() {
            Map<String, String> values = new ArrayMap<>();
            put(values, "ro.product.brand", brand);
            put(values, "ro.product.manufacturer", manufacturer);
            put(values, "ro.product.model", model);
            put(values, "ro.product.device", device);
            put(values, "ro.product.name", product);
            for (String partition : new String[] {"system", "system_ext", "product"}) {
                put(values, "ro.product." + partition + ".brand", brand);
                put(values, "ro.product." + partition + ".manufacturer", manufacturer);
                put(values, "ro.product." + partition + ".model", model);
                put(values, "ro.product." + partition + ".device", device);
                put(values, "ro.product." + partition + ".name", product);
            }
            put(values, "ro.build.id", buildId);
            put(values, "ro.build.display.id", displayId);
            put(values, "ro.build.version.incremental", incremental);
            put(values, "ro.build.fingerprint", fingerprint);
            put(values, "ro.system.build.fingerprint", fingerprint);
            put(values, "ro.system_ext.build.fingerprint", fingerprint);
            put(values, "ro.product.build.fingerprint", fingerprint);
            put(values, "ro.build.type", type);
            put(values, "ro.build.tags", tags);
            put(values, "ro.build.product", device);
            put(values, "ro.build.flavor", device + "-user");
            return values;
        }

        private static void put(Map<String, String> values, String key, String value) {
            if (value != null) values.put(key, value);
        }
    }

    private static final class PackageRule {
        String signer;
        String profile;
    }

    private static final class Config {
        final Map<String, Profile> profiles = new ArrayMap<>();
        final Map<String, String> signers = new ArrayMap<>();
        final Map<String, PackageRule> packages = new ArrayMap<>();

        static Config read(File file) throws Exception {
            Config config = new Config();
            try (FileInputStream input = new FileInputStream(file)) {
                XmlPullParser parser = Xml.newPullParser();
                parser.setInput(input, "utf-8");
                int type;
                while ((type = parser.next()) != XmlPullParser.END_DOCUMENT) {
                    if (type != XmlPullParser.START_TAG) continue;
                    switch (parser.getName()) {
                        case "profile":
                            Profile profile = new Profile();
                            profile.brand = attribute(parser, "brand");
                            profile.manufacturer = attribute(parser, "manufacturer");
                            profile.model = attribute(parser, "model");
                            profile.device = attribute(parser, "device");
                            profile.product = attribute(parser, "product");
                            profile.buildId = attribute(parser, "buildId");
                            profile.displayId = attribute(parser, "displayId");
                            profile.incremental = attribute(parser, "incremental");
                            profile.fingerprint = attribute(parser, "fingerprint");
                            profile.type = attribute(parser, "type");
                            profile.tags = attribute(parser, "tags");
                            config.profiles.put(attribute(parser, "name"), profile);
                            break;
                        case "signer":
                            config.signers.put(
                                    attribute(parser, "name"),
                                    attribute(parser, "sha256").toLowerCase(Locale.ROOT));
                            break;
                        case "package":
                            PackageRule rule = new PackageRule();
                            rule.signer = attribute(parser, "signer");
                            rule.profile = attribute(parser, "profile");
                            config.packages.put(attribute(parser, "name"), rule);
                            break;
                        default:
                            break;
                    }
                }
            }
            return config;
        }

        private static String attribute(XmlPullParser parser, String name) {
            String value = parser.getAttributeValue(null, name);
            if (value == null || value.isEmpty()) {
                throw new IllegalArgumentException("Missing " + name + " in " + CONFIG);
            }
            return value;
        }
    }
}
