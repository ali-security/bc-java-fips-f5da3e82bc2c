package org.bouncycastle.cert.crmf.test;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * The iteration count of an RFC 4211 PKMAC / CMP password-based MAC travels in the unauthenticated
 * PBMParameter of an incoming CMP message, so PKMACBuilder must bound it (positive, fits an int, and
 * below a default ceiling when no explicit maxIterations was given) before the iterated hash runs.
 */
public class SealPKMACIterationBoundTest
{
    private static final String PKMAC_MAX_ITERATION_COUNT = "org.bouncycastle.pkmac.max_iteration_count";

    private static final AlgorithmIdentifier OWF = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);
    private static final AlgorithmIdentifier MAC = new AlgorithmIdentifier(IANAObjectIdentifiers.hmacSHA1, DERNull.INSTANCE);
    private static final byte[] SALT = new byte[20];

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    private static PKMACBuilder builder()
    {
        return new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(SealTestUtil.BC));
    }

    @Test
    public void testPKMACIterationCountCeiling()
        throws Exception
    {
        // A PKMACBuilder with no explicit ceiling must still reject an attacker-declared iteration
        // count (from an untrusted CMP PBMParameter) before the iterated hash runs.
        PBMParameter hostile = new PBMParameter(SALT, OWF, Integer.MAX_VALUE, MAC);
        try
        {
            builder().setParameters(hostile);
            Assert.fail("no exception on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // A legitimate count is still accepted.
        PBMParameter benign = new PBMParameter(SALT, OWF, 1000, MAC);
        builder().setParameters(benign);
    }

    @Test
    public void testHostileCountRejectedOnVerifyPath()
        throws Exception
    {
        // the path a CMP responder takes when verifying password-based MAC protection
        PBMParameter hostile = new PBMParameter(SALT, OWF, Integer.MAX_VALUE, MAC);
        try
        {
            builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, hostile), "secret".toCharArray());
            Assert.fail("no exception from get() on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // a legitimate count still yields a working calculator
        PBMParameter benign = new PBMParameter(SALT, OWF, 1000, MAC);
        MacCalculator calc = builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, benign), "secret".toCharArray());
        calc.getOutputStream().write(new byte[]{1, 2, 3});
        Assert.assertEquals(20, calc.getMac().length);
    }

    @Test
    public void testOutOfRangeCountsRejected()
        throws Exception
    {
        // A count that is not positive, or does not fit an int, must be refused too: the iterated hash's
        // do-while runs about 2^31 times for Integer.MIN_VALUE, which is not above any ceiling.
        ASN1Integer[] badCounts = new ASN1Integer[]{
            new ASN1Integer(Integer.MIN_VALUE),
            new ASN1Integer(-1),
            new ASN1Integer(0),
            new ASN1Integer(BigInteger.valueOf(1).shiftLeft(40)) };
        for (int i = 0; i != badCounts.length; i++)
        {
            PBMParameter bad = new PBMParameter(new DEROctetString(SALT), OWF, badCounts[i], MAC);
            try
            {
                builder().setParameters(bad);
                Assert.fail("no exception on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }

            try
            {
                builder().get(new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, bad), "secret".toCharArray());
                Assert.fail("no exception from get() on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }
        }
    }

    @Test
    public void testExplicitCeilingTakesPrecedence()
        throws Exception
    {
        PBMParameter params = new PBMParameter(SALT, OWF, 5000, MAC);
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(SealTestUtil.BC), 1000).setParameters(params);
            Assert.fail("no exception on count above explicit ceiling");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count exceeds limit (5000 > 1000)", e.getMessage());
        }
    }

    @Test
    public void testDefaultCeilingConfigurable()
        throws Exception
    {
        PBMParameter params = new PBMParameter(SALT, OWF, 5000, MAC);
        String old = System.getProperty(PKMAC_MAX_ITERATION_COUNT);
        System.setProperty(PKMAC_MAX_ITERATION_COUNT, "2000");
        try
        {
            builder().setParameters(params);
            Assert.fail("no exception on count above configured default ceiling");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count exceeds limit (5000 > 2000)", e.getMessage());
        }
        finally
        {
            if (old == null)
            {
                System.clearProperty(PKMAC_MAX_ITERATION_COUNT);
            }
            else
            {
                System.setProperty(PKMAC_MAX_ITERATION_COUNT, old);
            }
        }
    }
}
