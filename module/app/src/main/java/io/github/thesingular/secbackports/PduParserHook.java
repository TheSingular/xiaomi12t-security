package io.github.thesingular.secbackports;

import static io.github.thesingular.secbackports.ModuleMain.TAG;

import android.util.Log;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedInterface.HookHandle;
import io.github.libxposed.api.XposedModule;

/**
 * Puts the guards of {@link PduParserFix} in front of the two stock parser methods, then proves
 * with {@link PduParserChecks} that they are in effect in this process. If a check fails, the
 * hooks are removed again, so the parser is either verified or stock, never in between.
 */
final class PduParserHook {
    private final XposedModule module;
    private final ClassLoader classLoader;
    private final List<HookHandle> handles = new ArrayList<>();

    PduParserHook(XposedModule module, ClassLoader classLoader) {
        this.module = module;
        this.classLoader = classLoader;
    }

    /**
     * Installs the hooks and checks them.
     *
     * @return one line saying whether the fixes are active in this process, for the status
     *     record
     */
    String install() throws Throwable {
        try {
            return installAndVerify();
        } catch (Throwable t) {
            // Whatever went wrong, do not leave unverified hooks behind.
            removeHooks();
            throw t;
        }
    }

    private String installAndVerify() throws Throwable {
        PduParserFix fix = new PduParserFix(classLoader,
                (cve, detail) -> module.log(Log.WARN, TAG, cve + ": " + detail));
        Class<?> parserClass = fix.parseContentType.getDeclaringClass();
        Constructor<?> newParser = parserClass.getConstructor(byte[].class, boolean.class);
        Method parse = parserClass.getMethod("parse");
        Method parseHeaders =
                parserClass.getDeclaredMethod("parseHeaders", ByteArrayInputStream.class);
        Method parseParts =
                parserClass.getDeclaredMethod("parseParts", ByteArrayInputStream.class);
        XposedInterface.Invoker<?, Method> stockParams = module.getInvoker(
                fix.parseContentTypeParams).setType(XposedInterface.Invoker.Type.ORIGIN);

        handles.add(module.hook(fix.parseContentType).setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.parseContentType(
                        chain.getArg(0), chain.getArg(1), args -> chain.proceed(args))));
        handles.add(module.hook(fix.parseContentTypeParams)
                .setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.parseContentTypeParams(
                        chain.getArg(0), chain.getArg(1), chain.getArg(2),
                        args -> chain.proceed(args),
                        args -> unwrapped(() -> stockParams.invoke(null, args)))));

        // The checks call the hooked methods the way any caller does, so they see the guards.
        PduParserChecks.Parser hooked = new PduParserChecks.Parser() {
            @Override
            public Object parseContentType(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map) throws Throwable {
                return unwrapped(() -> fix.parseContentType.invoke(null, stream, map));
            }

            @Override
            public void parseContentTypeParams(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map, int length) throws Throwable {
                unwrapped(() -> fix.parseContentTypeParams.invoke(null, stream, map, length));
            }

            @Override
            public Object parse(byte[] pdu) throws Throwable {
                return unwrapped(() -> parse.invoke(newParser.newInstance(pdu, false)));
            }
        };

        String[] types = fix.contentTypes();
        List<PduParserChecks.Outcome> direct = new ArrayList<>();
        direct.addAll(PduParserChecks.passThrough(hooked, types));
        direct.addAll(PduParserChecks.guards(hooked, types, false));
        if (!PduParserChecks.allOk(direct)) {
            removeHooks();
            String verdict = "NOT active; hooks removed. Failed: "
                    + PduParserChecks.failures(direct);
            module.log(Log.ERROR, TAG, "MMS PDU parser fixes " + verdict);
            return verdict;
        }

        // The guards hold when called directly. The stock callers are compiled code, though,
        // and reach a hooked method only through its entry point. Whole messages show that.
        List<PduParserChecks.Outcome> whole =
                PduParserChecks.fullParse(hooked, types, false, false);
        boolean deoptimized = false;
        if (!PduParserChecks.allOk(whole)) {
            // Run the callers in the interpreter, where a call cannot have been inlined.
            deoptimize(parseHeaders);
            deoptimize(parseParts);
            deoptimized = true;
            whole = PduParserChecks.fullParse(hooked, types, false, false);
        }
        if (!PduParserChecks.allOk(whole)) {
            removeHooks();
            String verdict = "NOT active; hooks removed. The guards work when called directly but"
                    + " not from the parser itself. Failed: " + PduParserChecks.failures(whole);
            module.log(Log.ERROR, TAG, "MMS PDU parser fixes " + verdict);
            return verdict;
        }
        String verdict = "active (" + PduParserFix.CVE_58865 + ", " + PduParserFix.CVE_58814
                + "): " + (direct.size() + whole.size()) + " checks passed"
                + (deoptimized ? " after deoptimizing the callers" : "");
        module.log(Log.INFO, TAG, "MMS PDU parser fixes " + verdict);
        return verdict;
    }

    private void removeHooks() {
        for (HookHandle handle : handles) {
            try {
                handle.unhook();
            } catch (Throwable t) {
                module.log(Log.ERROR, TAG, "Could not remove a hook", t);
            }
        }
        handles.clear();
    }

    private void deoptimize(Method method) {
        try {
            module.deoptimize(method);
        } catch (Throwable t) {
            module.log(Log.WARN, TAG, "Could not deoptimize " + method.getName(), t);
        }
    }

    private interface Reflective {
        Object run() throws ReflectiveOperationException;
    }

    /** Runs a reflective call and rethrows what the called code threw, unwrapped. */
    private static Object unwrapped(Reflective call) throws Throwable {
        try {
            return call.run();
        } catch (InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        }
    }
}
