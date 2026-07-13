/*
 * Copyright (C) 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

package android.app;

/** @hide */
interface IPuddingPrivacyManager {
    int getMode(String packageName, int userId, int group);
    String getPseudonym(String packageName, int userId, int kind, int index);
    double[] getFixedLocation(String packageName, int userId);

    void setPolicy(String packageName, int userId, int group, int mode,
            double latitude, double longitude);
    void resetPolicy(String packageName, int userId);
    void setIdentityCompatibilityEnabled(String packageName, int userId, boolean enabled);
    void applyRecommendedDefaults(int userId);

    boolean isWalletSupported();
    boolean isWalletEnabled();
    void setWalletEnabled(boolean enabled);
}
