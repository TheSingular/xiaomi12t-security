package io.github.thesingular.secbackports;

import java.io.ByteArrayInputStream;
import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Backport of the AOSP fix for CVE-2026-55265 (Android Security Bulletin 2026-10, reference
 * A-517377150) in the MMS PDU parser of the framework,
 * {@code com.google.android.mms.pdu.PduParser}: AOSP change
 * 825ab7ca77396c35d090994205ccdf06d110fc78, "Fix potential OOM in PduParser by using stream
 * skip".
 *
 * <p>A part of a multipart message declares the length of its header block, and a content
 * disposition header declares the length of its value. The unfixed parser takes both from the
 * message without comparing them with what is left of it, and allocates a buffer of that size:
 * in {@code skipWapValue}, when it skips the rest of a header block, and in
 * {@code parsePartHeaders}, when it skips the parameters of a content disposition.
 *
 * <p>The stock methods are left in place. Three guards work together:
 * <ul>
 *   <li>{@code skipWapValue}: a length that is negative or larger than the rest of the data is
 *       answered with -1, as the fixed code does, without reading anything.
 *   <li>{@code parseValueLength}, only while part headers are being parsed: a value length
 *       larger than the rest of the data is replaced by 0, so that the stock code allocates
 *       nothing, and the header block is marked as invalid.
 *   <li>{@code parsePartHeaders}: answers false for a header block marked as invalid, which is
 *       what the fixed code returns for it.
 * </ul>
 *
 * <p>Differences from the AOSP change, all on malformed input only:
 * <ul>
 *   <li>The fixed {@code parseParts} rejects a part whose declared header length exceeds the
 *       rest of the message before it reads the part. A method cannot be changed in the middle
 *       from outside, so here such a part is rejected a little later, when the parser tries to
 *       skip beyond the data. No message is returned either way.
 *   <li>After an oversized content disposition the fixed code returns at once. Here the stock
 *       loop first reads on to the end of the header block.
 *   <li>For a valid length the stock {@code skipWapValue} still runs and allocates a buffer, at
 *       most as large as the rest of the message; the fixed code calls {@code skip()} instead.
 * </ul>
 *
 * <p>The length of the part data is not handled here. It is checked by the fix for
 * CVE-2026-49932, which build OS2.0.219.0.VLQMIXM contains.
 */
final class PduLengthFix {
    static final String CVE_55265 = "CVE-2026-55265";

    private static final String PART = "com.google.android.mms.pdu.PduPart";

    final Method skipWapValue;
    final Method parseValueLength;
    final Method parsePartHeaders;
    private final Constructor<?> newParser;
    private final Method parse;
    private final Constructor<?> newPart;
    private final Class<?> partClass;
    private final PduParserFix.Reporter reporter;
    private final AtomicInteger hits = new AtomicInteger();
    /** The header block that {@code parsePartHeaders} is working on in this thread, if any. */
    private final ThreadLocal<HeaderBlock> current = new ThreadLocal<>();

    private static final class HeaderBlock {
        final HeaderBlock outer;
        boolean invalid;

        HeaderBlock(HeaderBlock outer) {
            this.outer = outer;
        }
    }

    PduLengthFix(ClassLoader loader, PduParserFix.Reporter reporter)
            throws ReflectiveOperationException {
        Class<?> parser = Class.forName(PduParserFix.PARSER, false, loader);
        partClass = Class.forName(PART, false, loader);
        skipWapValue = accessible(parser.getDeclaredMethod(
                "skipWapValue", ByteArrayInputStream.class, int.class));
        parseValueLength = accessible(parser.getDeclaredMethod(
                "parseValueLength", ByteArrayInputStream.class));
        parsePartHeaders = accessible(parser.getDeclaredMethod(
                "parsePartHeaders", ByteArrayInputStream.class, partClass, int.class));
        newParser = parser.getConstructor(byte[].class, boolean.class);
        parse = parser.getMethod("parse");
        newPart = partClass.getConstructor();
        this.reporter = reporter;
    }

    /** How often a guard of this class has changed what the stock code would have done. */
    int hits() {
        return hits.get();
    }

    /** Guard for {@code static int skipWapValue(ByteArrayInputStream, int)}. */
    Object skipWapValue(Object streamArg, Object lengthArg, PduParserFix.Original original)
            throws Throwable {
        if (streamArg instanceof ByteArrayInputStream && lengthArg instanceof Integer) {
            int length = (Integer) lengthArg;
            int available = ((ByteArrayInputStream) streamArg).available();
            if (length < 0 || length > available) {
                report("skip length " + length + " with " + available + " octets left");
                return -1;
            }
        }
        return original.call(streamArg, lengthArg);
    }

    /**
     * Guard for {@code boolean parsePartHeaders(ByteArrayInputStream, PduPart, int)}.
     *
     * @param original runs the stock method with its own arguments
     */
    Object parsePartHeaders(PduParserFix.Original original) throws Throwable {
        HeaderBlock block = new HeaderBlock(current.get());
        current.set(block);
        Object result;
        try {
            result = original.call();
        } catch (Throwable t) {
            // The fixed code has returned before the stock loop got as far as this.
            if (block.invalid) return Boolean.FALSE;
            throw t;
        } finally {
            if (block.outer == null) {
                current.remove();
            } else {
                current.set(block.outer);
            }
        }
        return block.invalid ? Boolean.FALSE : result;
    }

    /**
     * Guard for {@code static int parseValueLength(ByteArrayInputStream)}. Outside of
     * {@code parsePartHeaders} it changes nothing. Inside, the only caller is the content
     * disposition header, which goes on to allocate a buffer for what the length says is left
     * of its value.
     */
    Object parseValueLength(Object streamArg, PduParserFix.Original original) throws Throwable {
        Object result = original.call(streamArg);
        HeaderBlock block = current.get();
        if (block == null || !(result instanceof Integer)
                || !(streamArg instanceof ByteArrayInputStream)) {
            return result;
        }
        int length = (Integer) result;
        int available = ((ByteArrayInputStream) streamArg).available();
        if (length <= available) return result;
        block.invalid = true;
        report("value length " + length + " in a part header with " + available + " octets left");
        return 0;
    }

    /** {@code new PduParser(pdu, contentDisposition).parse()}, for the checks. */
    Object parse(byte[] pdu, boolean contentDisposition) throws Throwable {
        return invoke(parse, create(newParser, pdu, contentDisposition));
    }

    /**
     * Runs {@code parsePartHeaders} on a new part, in a parser that reads content dispositions,
     * for the checks.
     */
    PduLengthChecks.Part partHeaders(ByteArrayInputStream stream, int length) throws Throwable {
        Object parser = create(newParser, new byte[0], true);
        Object part = create(newPart);
        PduLengthChecks.Part result = new PduLengthChecks.Part();
        result.valid = Boolean.TRUE.equals(invoke(parsePartHeaders, parser, stream, part, length));
        result.location = bytes(part, "getContentLocation");
        result.filename = bytes(part, "getFilename");
        result.disposition = bytes(part, "getContentDisposition");
        return result;
    }

    /** Runs a reflective call and rethrows what the called code threw, unwrapped. */
    static Object invoke(Method method, Object target, Object... args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        }
    }

    private static Object create(Constructor<?> constructor, Object... args) throws Throwable {
        try {
            return constructor.newInstance(args);
        } catch (InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        }
    }

    private byte[] bytes(Object part, String getter) throws Throwable {
        return (byte[]) invoke(partClass.getMethod(getter), part);
    }

    private void report(String detail) {
        hits.incrementAndGet();
        try {
            reporter.applied(CVE_55265, detail);
        } catch (Throwable t) {
            // A failing log call must not turn a rejected length into an accepted one.
        }
    }

    private static <T extends AccessibleObject> T accessible(T member) {
        member.setAccessible(true);
        return member;
    }
}
