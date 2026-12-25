/*
 * Copyright (C) 2023-2024 The LineageOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.internal.util;

import android.app.ActivityThread;
import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.os.Process;
import android.os.SystemProperties;
import android.provider.Settings;
import android.util.Log;
import android.util.Xml;

import org.xmlpull.v1.XmlPullParser;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Native Play Integrity spoofing utility for GmsCore.
 */
public final class PlayIntegrityUtils {
    private static final String TAG = "PlayIntegrityUtils";
    private static final String PROP_PIF_ENABLED = "persist.sys.pif.enabled";
    private static final String PROP_PIF_VENDING = "persist.sys.pif.vending";
    private static final String PROP_PIF_PHOTOS = "persist.sys.pif.photos";
    private static final String PROP_HIDE_DEV = "persist.sys.pif.hide_dev";
    private static final String PACKAGE_GMS = "com.google.android.gms";
    private static final String PACKAGE_VENDING = "com.android.vending";
    private static final String PACKAGE_PHOTOS = "com.google.android.apps.photos";
    private static final String PROCESS_GMS_UNSTABLE = "com.google.android.gms.unstable";

    private static volatile boolean sIsGms = false;

    private static final Map<String, Object> sPropsToChange = new HashMap<>();
    static {
        sPropsToChange.put("BRAND", "google");
        sPropsToChange.put("MANUFACTURER", "Google");
        sPropsToChange.put("DEVICE", "akita");
        sPropsToChange.put("PRODUCT", "akita_beta");
        sPropsToChange.put("MODEL", "Pixel 8a");
        sPropsToChange.put("ID", "AP31.240617.015");
        sPropsToChange.put("FINGERPRINT",
                "google/akita_beta/akita:15/AP31.240617.015/12207491:user/release-keys");
        sPropsToChange.put("TAGS", "release-keys");
        sPropsToChange.put("TYPE", "user");
    }

    private PlayIntegrityUtils() {}

    /**
     * Spoofs Build properties when GmsCore unstable process starts.
     */
    public static void setProps(Context context) {
        if (context == null || !SystemProperties.getBoolean(PROP_PIF_ENABLED, true)) {
            return;
        }
        final String packageName = context.getPackageName();
        if (PACKAGE_PHOTOS.equals(packageName)
                && SystemProperties.getBoolean(PROP_PIF_PHOTOS, false)) {
            setPropValue("BRAND", "google");
            setPropValue("MANUFACTURER", "Google");
            setPropValue("DEVICE", "marlin");
            setPropValue("PRODUCT", "marlin");
            setPropValue("MODEL", "Pixel XL");
            setPropValue("FINGERPRINT",
                    "google/marlin/marlin:10/QP1A.191005.007.A3/5972272:user/release-keys");
            return;
        }
        final String processName = Application.getProcessName();
        final boolean isGmsUnstable =
                PACKAGE_GMS.equals(packageName) && PROCESS_GMS_UNSTABLE.equals(processName);
        final boolean isVending = PACKAGE_VENDING.equals(packageName)
                && SystemProperties.getBoolean(PROP_PIF_VENDING, false);
        if (!isGmsUnstable && !isVending) {
            return;
        }

        if (isGmsUnstable) {
            sIsGms = true;
        }
        for (Map.Entry<String, Object> entry : sPropsToChange.entrySet()) {
            setPropValue(entry.getKey(), entry.getValue());
        }
        setVersionPropValue("SECURITY_PATCH", "2024-08-05");
        setVersionPropValue("DEVICE_INITIAL_SDK_INT", 33);
    }

    /**
     * Blocks hardware key attestation for GmsCore unstable process so Play Integrity
     * falls back to Basic/Device integrity.
     */
    public static void onEngineGetCertificateChain() {
        if (!sIsGms || !SystemProperties.getBoolean(PROP_PIF_ENABLED, true)) {
            return;
        }
        for (StackTraceElement element : Thread.currentThread().getStackTrace()) {
            String className = element.getClassName();
            if (className != null && (className.contains("DroidGuard")
                    || className.contains("KeyAttestation"))) {
                Log.d(TAG, "Blocking hardware key attestation for GmsCore");
                throw new UnsupportedOperationException("Attestation not supported");
            }
        }
    }

    /**
     * Returns a custom certificate chain from /data/system/keybox.xml if
     * persist.sys.pif.keybox is enabled and the current package is targeted.
     */
    public static Certificate[] getKeyboxCertificateChain() {
        if (!SystemProperties.getBoolean("persist.sys.pif.keybox", false)) {
            return null;
        }
        File keyboxFile = new File("/data/system/keybox.xml");
        if (!keyboxFile.exists() || !keyboxFile.canRead()) {
            return null;
        }
        String pkg = Application.getProcessName();
        File targetFile = new File("/data/system/target.txt");
        if (targetFile.exists() && targetFile.canRead()) {
            boolean matched = false;
            try (BufferedReader br = new BufferedReader(new FileReader(targetFile))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty() && !trimmed.startsWith("#")
                            && pkg != null && pkg.startsWith(trimmed)) {
                        matched = true;
                        break;
                    }
                }
            } catch (Exception e) {
                Log.e(TAG, "Failed to read target.txt", e);
            }
            if (!matched) {
                return null;
            }
        } else if (!sIsGms) {
            return null;
        }

        List<Certificate> certs = new ArrayList<>();
        try {
            String xmlContent = null;
            Application app = ActivityThread.currentApplication();
            if (app != null) {
                xmlContent = Settings.Global.getString(
                        app.getContentResolver(), "pif_keybox_xml");
            }
            XmlPullParser parser = Xml.newPullParser();
            if (xmlContent != null && !xmlContent.isEmpty()) {
                parser.setInput(new java.io.StringReader(xmlContent));
            } else {
                keyboxFile = new File("/data/system/keybox.xml");
                if (!keyboxFile.exists() || !keyboxFile.canRead()) {
                    return null;
                }
                parser.setInput(new FileInputStream(keyboxFile), "UTF-8");
            }
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            int eventType = parser.getEventType();
            while (eventType != XmlPullParser.END_DOCUMENT) {
                if (eventType == XmlPullParser.START_TAG
                        && "Certificate".equals(parser.getName())) {
                    String pem = parser.nextText();
                    if (pem != null && pem.contains("BEGIN CERTIFICATE")) {
                        certs.add(cf.generateCertificate(
                                new ByteArrayInputStream(pem.trim().getBytes(StandardCharsets.UTF_8))));
                    }
                }
                eventType = parser.next();
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to parse keybox.xml", e);
            return null;
        }
        return certs.isEmpty() ? null : certs.toArray(new Certificate[0]);
    }

    /**
     * Returns true if Developer Options / ADB should be hidden from the calling app.
     */
    public static boolean shouldHideDevOptions(String name) {
        if (Process.myUid() < Process.FIRST_APPLICATION_UID) {
            return false;
        }
        if (!SystemProperties.getBoolean(PROP_HIDE_DEV, false)) {
            return false;
        }
        return "development_settings_enabled".equals(name) || "adb_enabled".equals(name);
    }

    private static void setPropValue(String key, Object value) {
        try {
            Field field = Build.class.getDeclaredField(key);
            field.setAccessible(true);
            field.set(null, value);
            field.setAccessible(false);
        } catch (NoSuchFieldException | IllegalAccessException e) {
            Log.e(TAG, "Failed to set Build." + key, e);
        }
    }

    private static void setVersionPropValue(String key, Object value) {
        try {
            Field field = Build.VERSION.class.getDeclaredField(key);
            field.setAccessible(true);
            field.set(null, value);
            field.setAccessible(false);
        } catch (NoSuchFieldException | IllegalAccessException e) {
            Log.e(TAG, "Failed to set Build.VERSION." + key, e);
        }
    }
}
