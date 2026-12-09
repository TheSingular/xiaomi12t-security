package io.github.thesingular.secbackports;

import android.app.Application;
import android.util.Log;

import java.io.File;
import java.util.concurrent.atomic.AtomicBoolean;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam;

/** Entry point, listed in META-INF/xposed/java_init.list. */
public final class ModuleMain extends XposedModule {
    static final String TAG = "SecBackports";
    /** Same as versionName in app/build.gradle.kts; written into the status record. */
    static final String VERSION = "1.0.1";

    /** The fixed code is framework code, shared by every package of a process: install once. */
    private final AtomicBoolean installed = new AtomicBoolean();

    @Override
    public void onPackageReady(PackageReadyParam param) {
        if (!param.isFirstPackage() || !installed.compareAndSet(false, true)) return;
        String result;
        try {
            result = new PduParserHook(this, param.getClassLoader()).install();
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "Could not install the MMS PDU parser fixes", t);
            result = "NOT active; could not install: " + t;
        }
        record(param, "mms-pdu-parser", result);
    }

    /** Writes the result where it outlives the log buffer; see {@link StatusRecord}. */
    private void record(PackageReadyParam param, String fix, String result) {
        try {
            File file = StatusRecord.append(
                    param.getApplicationInfo(), Application.getProcessName(), fix, result);
            log(Log.INFO, TAG, "Status recorded in " + file);
        } catch (Throwable t) {
            log(Log.WARN, TAG, "Could not record the status", t);
        }
    }
}
