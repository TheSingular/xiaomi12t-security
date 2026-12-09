package io.github.thesingular.secbackports;

import java.io.ByteArrayInputStream;
import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;

/**
 * Backport of two AOSP fixes for the MMS PDU parser of the framework,
 * {@code com.google.android.mms.pdu.PduParser}:
 *
 * <ul>
 *   <li>CVE-2026-58865 (Android Security Bulletin 2026-10), AOSP change
 *       60f9d9a0bcac12ff87eec843d42693a18164f5e0: an unchecked index into the table of
 *       well-known content types, and two null dereferences while reading content type
 *       parameters.
 *   <li>CVE-2026-58814 (bulletin 2026-11), AOSP change
 *       7fb1f1303eaf1766e49b27add02f1c3c7c719f82: a negative value length that passes the
 *       length check and turns into a huge allocation.
 * </ul>
 *
 * <p>The stock methods are left in place. Each guard below looks at the input first and either
 * returns what the fixed AOSP code returns, or hands the call to the stock method unchanged.
 * This class has no dependency on the hooking framework, so the same code runs under the hook
 * and in the on-device test harness.
 *
 * <p>Differences from the AOSP change, all on malformed input only:
 * <ul>
 *   <li>A missing parameter map is replaced by a scratch map instead of guarding each
 *       {@code put}. The result is the same: nothing is stored.
 *   <li>An empty charset parameter makes the stock method throw. The guard then calls the
 *       stock method again for the rest of the parameter block, which is what the fixed loop
 *       does next. After {@link #MAX_RESUMES} such parameters in one block the rest of the
 *       block is skipped instead of parsed.
 * </ul>
 */
final class PduParserFix {
    static final String PARSER = "com.google.android.mms.pdu.PduParser";
    static final String CVE_58865 = "CVE-2026-58865";
    static final String CVE_58814 = "CVE-2026-58814";

    private static final String CONTENT_TYPES = "com.google.android.mms.pdu.PduContentTypes";
    private static final String PARAMS_METHOD = "parseContentTypeParams";

    /** A first octet below this value starts a value length (WSP content-general-form). */
    private static final int TEXT_MIN = 32;
    /** A first octet above this value is a well-known content type (WSP short-integer). */
    private static final int TEXT_MAX = 127;
    /** Empty charset parameters handled per parameter block before the rest is skipped. */
    static final int MAX_RESUMES = 8;

    /** Runs the stock method with the given arguments. */
    interface Original {
        Object call(Object... args) throws Throwable;
    }

    /** Told each time a guard changes what the stock code would have done. */
    interface Reporter {
        void applied(String cve, String detail);
    }

    final Method parseContentType;
    final Method parseContentTypeParams;
    private final Method parseValueLength;
    private final String[] contentTypes;
    private final Reporter reporter;

    PduParserFix(ClassLoader loader, Reporter reporter) throws ReflectiveOperationException {
        Class<?> parser = Class.forName(PARSER, false, loader);
        parseContentType = accessible(parser.getDeclaredMethod(
                "parseContentType", ByteArrayInputStream.class, HashMap.class));
        parseContentTypeParams = accessible(parser.getDeclaredMethod(
                PARAMS_METHOD, ByteArrayInputStream.class, HashMap.class, Integer.class));
        parseValueLength = accessible(parser.getDeclaredMethod(
                "parseValueLength", ByteArrayInputStream.class));
        Field table = accessible(
                Class.forName(CONTENT_TYPES, false, loader).getDeclaredField("contentTypes"));
        contentTypes = (String[]) table.get(null);
        if (contentTypes == null || contentTypes.length == 0) {
            throw new NoSuchFieldException("The table of well-known content types is empty");
        }
        this.reporter = reporter;
    }

    /** The table of well-known content types of the running framework. */
    String[] contentTypes() {
        return contentTypes;
    }

    /**
     * Guard for {@code parseContentType(ByteArrayInputStream, HashMap)}.
     *
     * <p>Returns the type "any" in the two cases the fixed AOSP code does, leaving the stream
     * where the fixed code leaves it. In every other case the stream is rewound and the stock
     * method runs.
     */
    Object parseContentType(Object streamArg, Object mapArg, Original original) throws Throwable {
        if (!(streamArg instanceof ByteArrayInputStream)) {
            return original.call(streamArg, mapArg);
        }
        ByteArrayInputStream stream = (ByteArrayInputStream) streamArg;
        String cve = null;
        String detail = null;
        stream.mark(1);
        try {
            int first = stream.read(); // -1 at the end of the data, as the stock code reads it
            int cur = first & 0xFF;
            if (cur < TEXT_MIN) {
                stream.reset();
                int length = (Integer) parseValueLength.invoke(null, stream);
                if (length < 0) {
                    // The stock check is only "length > available". A negative length passes
                    // it and later underflows into the length of the parameter block.
                    cve = CVE_58814;
                    detail = "negative value length " + length;
                }
            } else if (cur > TEXT_MAX) {
                int index = first & 0x7F; // what parseShortInteger() makes of this octet
                if (index >= contentTypes.length) {
                    cve = CVE_58865;
                    detail = "content type index " + index + " is outside the table of "
                            + contentTypes.length;
                }
            }
        } catch (Throwable t) {
            // The guard could not decide; the stock code gets the untouched input.
            cve = null;
        }
        if (cve == null) {
            stream.reset();
            return original.call(streamArg, mapArg);
        }
        // The octets read so far stay consumed: the fixed code returns from the same position.
        reporter.applied(cve, detail);
        return contentTypes[0].getBytes();
    }

    /**
     * Guard for {@code parseContentTypeParams(ByteArrayInputStream, HashMap, Integer)}.
     *
     * @param original runs the stock method for the first attempt
     * @param resume runs the stock method for the rest of the block after an empty charset
     */
    Object parseContentTypeParams(Object streamArg, Object mapArg, Object lengthArg,
            Original original, Original resume) throws Throwable {
        if (!(streamArg instanceof ByteArrayInputStream) || !(lengthArg instanceof Integer)) {
            return original.call(streamArg, mapArg, lengthArg);
        }
        ByteArrayInputStream stream = (ByteArrayInputStream) streamArg;
        // The ELEMENT_DESCRIPTOR header passes no map. Two of the stock "put" calls do not
        // check for that. With a scratch map they store into nothing instead of throwing.
        Object map = mapArg != null ? mapArg : new HashMap<Integer, Object>();
        int remaining = (Integer) lengthArg;
        Original call = original;
        for (int resumes = 0; ; resumes++) {
            int before = stream.available();
            try {
                return call.call(stream, map, Integer.valueOf(remaining));
            } catch (NullPointerException e) {
                if (!isEmptyCharset(e)) throw e;
                int consumed = before - stream.available();
                if (consumed <= 0) throw e;
                // The stock loop has read the parameter and its empty value. The fixed loop
                // stores nothing for it and goes on with what is left of the block.
                remaining -= consumed;
                if (resumes == 0) reporter.applied(CVE_58865, "empty charset parameter skipped");
                if (remaining <= 0) return null;
                if (resumes + 1 >= MAX_RESUMES) {
                    long skipped = stream.skip(remaining);
                    reporter.applied(CVE_58865, "more than " + MAX_RESUMES
                            + " empty charset parameters; skipped the last " + skipped
                            + " octets of the parameter block");
                    return null;
                }
                call = resume;
            }
        }
    }

    /**
     * True if the exception comes from building a string out of a missing charset value: the
     * innermost frames are in {@code java.lang.String*} and their caller is the stock
     * parameter loop. Any other null dereference is not this bug and is passed on.
     */
    private static boolean isEmptyCharset(NullPointerException e) {
        boolean inString = false;
        for (StackTraceElement frame : e.getStackTrace()) {
            String owner = frame.getClassName();
            if (owner.startsWith("java.lang.String")) {
                inString = true;
                continue;
            }
            return inString && PARSER.equals(owner) && PARAMS_METHOD.equals(frame.getMethodName());
        }
        return false;
    }

    private static <T extends AccessibleObject> T accessible(T member) {
        member.setAccessible(true);
        return member;
    }
}
