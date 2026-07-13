/*
 * Copyright (C) 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

package android.app;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.location.Location;
import android.net.Uri;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.os.SystemClock;
import android.os.UserHandle;
import android.util.Log;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Client and framework hooks for pudding's signer-bound privacy policy.
 *
 * @hide
 */
public final class PuddingPrivacyManager {
    private static final String TAG = "PuddingPrivacy";
    public static final String SERVICE_NAME = "pudding_privacy";

    public static final int GROUP_CONTACTS = 1;
    public static final int GROUP_CALENDAR = 2;
    public static final int GROUP_LOCATION = 3;
    public static final int GROUP_PHONE = 4;
    public static final int GROUP_CAMERA = 5;
    public static final int GROUP_MICROPHONE = 6;
    public static final int GROUP_SMS = 7;

    public static final int MODE_REAL = 0;
    public static final int MODE_EMPTY = 1;
    public static final int MODE_DENY = 2;
    public static final int MODE_APPROXIMATE = 3;
    public static final int MODE_FIXED = 4;
    public static final int MODE_PSEUDONYM = 5;

    public static final int PHONE_DEVICE_ID = 1;
    public static final int PHONE_IMEI = 2;
    public static final int PHONE_ICCID = 3;
    public static final int PHONE_IMSI = 4;
    public static final int PHONE_NUMBER = 5;

    private PuddingPrivacyManager() {}

    @Nullable
    private static IPuddingPrivacyManager getService() {
        return IPuddingPrivacyManager.Stub.asInterface(ServiceManager.getService(SERVICE_NAME));
    }

    public static int getMode(@NonNull Context context, int group) {
        IPuddingPrivacyManager service = getService();
        if (service == null) return MODE_REAL;
        try {
            return service.getMode(context.getOpPackageName(), UserHandle.myUserId(), group);
        } catch (RemoteException | RuntimeException error) {
            Log.w(TAG, "Failing open after policy lookup failure", error);
            return MODE_REAL;
        }
    }

    public static void enforceContentQuery(@NonNull Context context, @NonNull Uri uri) {
        int group = contentGroup(uri);
        if (group != 0 && getMode(context, group) == MODE_DENY) {
            throw new SecurityException("Access denied by pudding privacy policy");
        }
    }

    /**
     * Returns a synthetic empty cursor before the real provider is contacted. This keeps EMPTY
     * distinct from a permission failure and prevents the provider from observing a query that the
     * user chose to fake.
     */
    @Nullable
    public static Cursor createEmptyContentQueryIfNeeded(
            @NonNull Context context, @NonNull Uri uri, @Nullable String[] projection) {
        int group = contentGroup(uri);
        if (group == 0 || getMode(context, group) != MODE_EMPTY) return null;
        return new MatrixCursor(projection == null ? new String[0] : projection, 0);
    }

    @Nullable
    public static Cursor filterContentQuery(
            @NonNull Context context, @NonNull Uri uri, @Nullable Cursor cursor) {
        int group = contentGroup(uri);
        if (group == 0 || getMode(context, group) != MODE_EMPTY || cursor == null) {
            return cursor;
        }
        String[] columns = cursor.getColumnNames();
        cursor.close();
        return new MatrixCursor(columns, 0);
    }

    private static int contentGroup(Uri uri) {
        String authority = uri.getAuthority();
        if ("com.android.contacts".equals(authority)) return GROUP_CONTACTS;
        if ("com.android.calendar".equals(authority)) return GROUP_CALENDAR;
        if ("sms".equals(authority) || "mms".equals(authority) || "mms-sms".equals(authority)) {
            return GROUP_SMS;
        }
        return 0;
    }

    @Nullable
    public static String getPhoneReplacement(@NonNull Context context, int kind, int index) {
        int mode = getMode(context, GROUP_PHONE);
        if (mode == MODE_REAL) return null;
        if (mode == MODE_DENY) {
            throw new SecurityException("Phone identifiers denied by pudding privacy policy");
        }
        if (mode != MODE_PSEUDONYM) return "";

        IPuddingPrivacyManager service = getService();
        if (service == null) return "";
        try {
            String value =
                    service.getPseudonym(
                            context.getOpPackageName(), UserHandle.myUserId(), kind, index);
            return value == null ? "" : value;
        } catch (RemoteException | RuntimeException error) {
            Log.w(TAG, "Returning an empty identifier after policy failure", error);
            return "";
        }
    }

    @Nullable
    public static Location transformLocation(
            @NonNull Context context, @Nullable Location location) {
        int mode = getMode(context, GROUP_LOCATION);
        if (mode == MODE_REAL) return location;
        if (mode == MODE_DENY) {
            throw new SecurityException("Location denied by pudding privacy policy");
        }
        if (mode == MODE_EMPTY) return null;
        if (location == null && mode != MODE_FIXED) return null;

        Location result = location == null ? new Location("pudding") : new Location(location);
        if (mode == MODE_FIXED) {
            IPuddingPrivacyManager service = getService();
            if (service == null) return null;
            try {
                double[] fixed =
                        service.getFixedLocation(context.getOpPackageName(), UserHandle.myUserId());
                if (fixed == null
                        || fixed.length != 2
                        || !Double.isFinite(fixed[0])
                        || fixed[0] < -90
                        || fixed[0] > 90
                        || !Double.isFinite(fixed[1])
                        || fixed[1] < -180
                        || fixed[1] > 180) {
                    return null;
                }
                result.setLatitude(fixed[0]);
                result.setLongitude(fixed[1]);
                result.setAccuracy(
                        result.hasAccuracy() ? Math.max(result.getAccuracy(), 1000f) : 1000f);
                if (location == null) {
                    result.setTime(System.currentTimeMillis());
                    result.setElapsedRealtimeNanos(SystemClock.elapsedRealtimeNanos());
                }
            } catch (RemoteException | RuntimeException error) {
                Log.w(TAG, "Returning no fixed location after policy failure", error);
                return null;
            }
        } else if (mode == MODE_APPROXIMATE) {
            result.setLatitude(Math.rint(result.getLatitude() * 50.0) / 50.0);
            result.setLongitude(Math.rint(result.getLongitude() * 50.0) / 50.0);
            result.setAccuracy(Math.max(result.getAccuracy(), 2000f));
        }
        result.removeAltitude();
        result.removeBearing();
        result.removeBearingAccuracy();
        result.removeSpeed();
        result.removeSpeedAccuracy();
        result.removeVerticalAccuracy();
        result.setExtras(null);
        return result;
    }

    @NonNull
    public static List<Location> transformLocations(
            @NonNull Context context, @NonNull List<Location> locations) {
        int mode = getMode(context, GROUP_LOCATION);
        if (mode == MODE_EMPTY) return Collections.emptyList();
        if (mode == MODE_DENY) {
            throw new SecurityException("Location denied by pudding privacy policy");
        }
        if (mode == MODE_REAL) return locations;
        List<Location> result = new ArrayList<>(locations.size());
        for (Location location : locations) {
            Location transformed = transformLocation(context, location);
            if (transformed != null) result.add(transformed);
        }
        return result;
    }

    public static void enforcePendingIntentLocationPolicy(@NonNull Context context) {
        int mode = getMode(context, GROUP_LOCATION);
        // PendingIntent delivery is assembled in system_server and bypasses the
        // in-process listener transform below. Only REAL can use that path
        // without exposing an unfiltered precise location.
        if (mode != MODE_REAL) {
            throw new SecurityException(
                    "PendingIntent location delivery is disabled by pudding privacy policy");
        }
    }
}
