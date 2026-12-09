package io.github.thesingular.secbackports;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * On-device test of the MMS PDU parser fixes, without the hooking framework.
 *
 * <p>Runs with {@code app_process} in a process of its own, against the parser classes of the
 * phone's framework. It runs the checks twice: against the stock methods, which shows what the
 * installed build does with the malformed inputs, and against the guards of
 * {@link PduParserFix} wrapped around the same stock methods, which is the code the hook runs.
 * Whole messages can only be parsed by the stock parser here; with the guards they need the
 * hook, and the module checks them itself when it loads.
 */
public final class Harness {
    private Harness() { }

    public static void main(String[] args) throws Throwable {
        List<String> applied = new ArrayList<>();
        PduParserFix fix = new PduParserFix(null, (cve, detail) -> applied.add(cve + ": " + detail));
        Class<?> parserClass = fix.parseContentType.getDeclaringClass();
        Constructor<?> newParser = parserClass.getConstructor(byte[].class, boolean.class);
        Method parse = parserClass.getMethod("parse");
        String[] types = fix.contentTypes();

        PduParserChecks.Parser stock = new PduParserChecks.Parser() {
            @Override
            public Object parseContentType(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map) throws Throwable {
                return call(fix.parseContentType, stream, map);
            }

            @Override
            public void parseContentTypeParams(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map, int length) throws Throwable {
                call(fix.parseContentTypeParams, stream, map, length);
            }

            @Override
            public Object parse(byte[] pdu) throws Throwable {
                try {
                    return parse.invoke(newParser.newInstance(pdu, false));
                } catch (InvocationTargetException e) {
                    throw e.getCause();
                }
            }
        };

        PduParserChecks.Parser guarded = new PduParserChecks.Parser() {
            @Override
            public Object parseContentType(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map) throws Throwable {
                return fix.parseContentType(stream, map, a -> call(fix.parseContentType, a));
            }

            @Override
            public void parseContentTypeParams(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map, int length) throws Throwable {
                fix.parseContentTypeParams(stream, map, length,
                        a -> call(fix.parseContentTypeParams, a),
                        a -> call(fix.parseContentTypeParams, a));
            }

            @Override
            public Object parse(byte[] pdu) {
                throw new UnsupportedOperationException("needs the hook");
            }
        };

        System.out.println("build: " + property("ro.build.version.incremental")
                + ", patch level " + property("ro.build.version.security_patch")
                + ", content type table: " + types.length + " entries");

        Map<String, String[]> rows = new LinkedHashMap<>();
        List<PduParserChecks.Outcome> stockDirect = new ArrayList<>();
        stockDirect.addAll(PduParserChecks.passThrough(stock, types));
        stockDirect.addAll(PduParserChecks.guards(stock, types, true));
        List<PduParserChecks.Outcome> guardedDirect = new ArrayList<>();
        guardedDirect.addAll(PduParserChecks.passThrough(guarded, types));
        guardedDirect.addAll(PduParserChecks.guards(guarded, types, false));
        for (PduParserChecks.Outcome o : stockDirect) rows.put(o.name, new String[] {o.detail, "-"});
        for (PduParserChecks.Outcome o : guardedDirect) {
            rows.computeIfAbsent(o.name, k -> new String[] {"-", "-"})[1] = o.detail;
        }
        for (PduParserChecks.Outcome o : PduParserChecks.fullParse(stock, types, true, true)) {
            rows.put(o.name, new String[] {o.detail, "needs the hook"});
        }

        System.out.println(String.format("%-52s | %-42s | %s", "check", "stock", "with the guards"));
        for (Map.Entry<String, String[]> row : rows.entrySet()) {
            System.out.println(String.format("%-52s | %-42s | %s",
                    row.getKey(), row.getValue()[0], row.getValue()[1]));
        }
        System.out.println("guards applied " + applied.size() + " times:");
        for (String line : applied) System.out.println("  " + line);

        boolean ok = PduParserChecks.allOk(guardedDirect)
                && PduParserChecks.allOk(PduParserChecks.passThrough(stock, types));
        System.out.println(ok ? "RESULT: the guards pass every check"
                : "RESULT: FAILED: " + PduParserChecks.failures(guardedDirect));
        System.exit(ok ? 0 : 1);
    }

    private static Object call(Method method, Object... args) throws Throwable {
        try {
            return method.invoke(null, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static String property(String name) {
        try {
            return (String) Class.forName("android.os.SystemProperties")
                    .getMethod("get", String.class).invoke(null, name);
        } catch (Throwable t) {
            return "?";
        }
    }
}
