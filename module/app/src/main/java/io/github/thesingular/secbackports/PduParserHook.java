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
 * Puts the guards of {@link PduParserFix} and {@link PduLengthFix} in front of the stock parser
 * methods, then proves with {@link PduParserChecks} and {@link PduLengthChecks} that they are in
 * effect in this process.
 *
 * <p>The two fixes are installed and checked as separate groups. If a check of a group fails,
 * the hooks of that group are removed again, so each part of the parser is either verified or
 * stock, never in between, and a problem in one group does not take the other one with it.
 */
final class PduParserHook {
    private final XposedModule module;
    private final ClassLoader classLoader;

    /** The hooks of one fix, with what became of them. */
    private static final class Group {
        final String cves;
        final List<HookHandle> handles = new ArrayList<>();
        int checks;
        boolean deoptimized;
        /** Null while the group is active, otherwise why it is not. */
        String failure;
        /** Runs every check of the group again; set once the group is installed. */
        Recheck recheck;

        Group(String cves) {
            this.cves = cves;
        }
    }

    private interface Installer {
        void install(Group group) throws Throwable;
    }

    private interface Recheck {
        List<PduParserChecks.Outcome> run();
    }

    PduParserHook(XposedModule module, ClassLoader classLoader) {
        this.module = module;
        this.classLoader = classLoader;
    }

    /**
     * Installs the hooks and checks them.
     *
     * @return one line saying which fixes are active in this process, for the status record
     */
    String install() {
        Group types = new Group(PduParserFix.CVE_58865 + ", " + PduParserFix.CVE_58814);
        Group lengths = new Group(PduLengthFix.CVE_55265);
        run(types, this::installContentTypeGuards);
        run(lengths, this::installLengthGuards);
        if (types.failure == null && lengths.failure == null) keepFirstGroupIntact(types, lengths);
        String verdict = verdict(types, lengths);
        boolean allActive = types.failure == null && lengths.failure == null;
        module.log(allActive ? Log.INFO : Log.ERROR, TAG, "MMS PDU parser fixes " + verdict);
        return verdict;
    }

    private void run(Group group, Installer installer) {
        try {
            installer.install(group);
        } catch (Throwable t) {
            module.log(Log.ERROR, TAG, "Could not install the guards for " + group.cves, t);
            group.failure = "could not install: " + t;
        }
        // Whatever went wrong, do not leave unverified hooks behind.
        if (group.failure != null) removeHooks(group);
    }

    /**
     * The second group hooks {@code parseValueLength}, which the guards of the first group
     * call. The first group was checked before that hook existed, so its checks are run once
     * more. If they do not hold any longer, the second group goes, not the first.
     */
    private void keepFirstGroupIntact(Group first, Group second) {
        String broken = failuresOf(first);
        if (broken == null) return;
        second.failure = "removed, because with these guards in place the checks for "
                + first.cves + " failed: " + broken;
        removeHooks(second);
        broken = failuresOf(first);
        if (broken != null) {
            first.failure = "Failed after the other guards were removed: " + broken;
            removeHooks(first);
        }
    }

    private static String failuresOf(Group group) {
        List<PduParserChecks.Outcome> outcomes;
        try {
            outcomes = group.recheck.run();
        } catch (Throwable t) {
            return "the checks could not be run: " + t;
        }
        return PduParserChecks.allOk(outcomes) ? null : PduParserChecks.failures(outcomes);
    }

    private static String verdict(Group... groups) {
        StringBuilder active = new StringBuilder();
        StringBuilder failed = new StringBuilder();
        int checks = 0;
        boolean deoptimized = false;
        for (Group group : groups) {
            if (group.failure == null) {
                if (active.length() > 0) active.append(", ");
                active.append(group.cves);
                checks += group.checks;
                deoptimized |= group.deoptimized;
            } else {
                if (failed.length() > 0) failed.append(' ');
                failed.append('(').append(group.cves).append(") ").append(group.failure);
            }
        }
        String passed = checks + " checks passed"
                + (deoptimized ? " after deoptimizing the callers" : "");
        if (failed.length() == 0) return "active (" + active + "): " + passed;
        if (active.length() == 0) return "NOT active; hooks removed. " + failed;
        return "partly active (" + active + "): " + passed
                + ". NOT active; hooks removed. " + failed;
    }

    /** CVE-2026-58865 and CVE-2026-58814: the content type and its parameters. */
    private void installContentTypeGuards(Group group) throws Throwable {
        PduParserFix fix = new PduParserFix(classLoader,
                (cve, detail) -> module.log(Log.WARN, TAG, cve + ": " + detail));
        Class<?> parserClass = fix.parseContentType.getDeclaringClass();
        Constructor<?> newParser = parserClass.getConstructor(byte[].class, boolean.class);
        Method parse = parserClass.getMethod("parse");
        Method parseHeaders =
                parserClass.getDeclaredMethod("parseHeaders", ByteArrayInputStream.class);
        XposedInterface.Invoker<?, Method> stockParams = module.getInvoker(
                fix.parseContentTypeParams).setType(XposedInterface.Invoker.Type.ORIGIN);

        group.handles.add(module.hook(fix.parseContentType)
                .setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.parseContentType(
                        chain.getArg(0), chain.getArg(1), args -> chain.proceed(args))));
        group.handles.add(module.hook(fix.parseContentTypeParams)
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
            group.failure = "Failed: " + PduParserChecks.failures(direct);
            return;
        }

        // The guards hold when called directly. The stock callers are compiled code, though,
        // and reach a hooked method only through its entry point. Whole messages show that.
        List<PduParserChecks.Outcome> whole = PduParserChecks.fullParse(hooked, types, false);
        if (!PduParserChecks.allOk(whole)) {
            // Run the callers in the interpreter, where a call cannot have been inlined.
            deoptimize(parseHeaders);
            deoptimizePartsLoop(parserClass);
            group.deoptimized = true;
            whole = PduParserChecks.fullParse(hooked, types, false);
        }
        if (!PduParserChecks.allOk(whole)) {
            group.failure = "The guards work when called directly but not from the parser itself."
                    + " Failed: " + PduParserChecks.failures(whole);
            return;
        }
        group.checks = direct.size() + whole.size();
        group.recheck = () -> {
            List<PduParserChecks.Outcome> all = new ArrayList<>();
            all.addAll(PduParserChecks.passThrough(hooked, types));
            all.addAll(PduParserChecks.guards(hooked, types, false));
            all.addAll(PduParserChecks.fullParse(hooked, types, false));
            return all;
        };
    }

    /** CVE-2026-55265: lengths that exceed the rest of the message. */
    private void installLengthGuards(Group group) throws Throwable {
        PduLengthFix fix = new PduLengthFix(classLoader,
                (cve, detail) -> module.log(Log.WARN, TAG, cve + ": " + detail));

        // The stock loop over the part headers calls the two small methods guarded below.
        // Compiled code may have such a call inlined, out of reach of a hook. So the loop is
        // handed to the interpreter, and that before it is hooked itself.
        deoptimize(fix.parsePartHeaders);

        group.handles.add(module.hook(fix.skipWapValue)
                .setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.skipWapValue(
                        chain.getArg(0), chain.getArg(1), args -> chain.proceed(args))));
        group.handles.add(module.hook(fix.parseValueLength)
                .setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.parseValueLength(
                        chain.getArg(0), args -> chain.proceed(args))));
        group.handles.add(module.hook(fix.parsePartHeaders)
                .setExceptionMode(ExceptionMode.PROTECTIVE)
                .intercept(chain -> fix.parsePartHeaders(args -> chain.proceed())));

        PduLengthChecks.Parser hooked = new PduLengthChecks.Parser() {
            @Override
            public int skipWapValue(ByteArrayInputStream stream, int length) throws Throwable {
                return (Integer) PduLengthFix.invoke(fix.skipWapValue, null, stream, length);
            }

            @Override
            public PduLengthChecks.Part partHeaders(ByteArrayInputStream stream, int length)
                    throws Throwable {
                return fix.partHeaders(stream, length);
            }

            @Override
            public Object parse(byte[] pdu, boolean contentDisposition) throws Throwable {
                return fix.parse(pdu, contentDisposition);
            }

            @Override
            public int guardHits() {
                return fix.hits();
            }
        };

        List<PduParserChecks.Outcome> direct = new ArrayList<>();
        direct.addAll(PduLengthChecks.skipPassThrough(hooked));
        direct.addAll(PduLengthChecks.skipGuards(hooked, false));
        direct.addAll(PduLengthChecks.partHeaderPassThrough(hooked));
        direct.addAll(PduLengthChecks.partHeaderGuards(hooked, false));
        if (!PduParserChecks.allOk(direct)) {
            group.failure = "Failed: " + PduParserChecks.failures(direct);
            return;
        }

        // Whole messages show that the stock loop over the parts reaches the hooked method.
        List<PduParserChecks.Outcome> whole = wholeMessages(hooked);
        if (!PduParserChecks.allOk(whole)) {
            deoptimizePartsLoop(fix.parsePartHeaders.getDeclaringClass());
            group.deoptimized = true;
            whole = wholeMessages(hooked);
        }
        if (!PduParserChecks.allOk(whole)) {
            group.failure = "The guards work when called directly but not from the parser itself."
                    + " Failed: " + PduParserChecks.failures(whole);
            return;
        }
        group.checks = direct.size() + whole.size();
    }

    private static List<PduParserChecks.Outcome> wholeMessages(PduLengthChecks.Parser parser) {
        List<PduParserChecks.Outcome> out = new ArrayList<>();
        out.addAll(PduLengthChecks.fullParsePassThrough(parser));
        out.addAll(PduLengthChecks.fullParseGuards(parser, false));
        return out;
    }

    private void removeHooks(Group group) {
        for (HookHandle handle : group.handles) {
            try {
                handle.unhook();
            } catch (Throwable t) {
                module.log(Log.ERROR, TAG, "Could not remove a hook", t);
            }
        }
        group.handles.clear();
    }

    /**
     * Hands the loop over the parts of a message to the interpreter. Since the fix for
     * CVE-2026-49932 it is a private method behind {@code parseParts(ByteArrayInputStream)},
     * so every method of that name is taken.
     */
    private void deoptimizePartsLoop(Class<?> parserClass) {
        for (Method method : parserClass.getDeclaredMethods()) {
            if (method.getName().equals("parseParts")) deoptimize(method);
        }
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
