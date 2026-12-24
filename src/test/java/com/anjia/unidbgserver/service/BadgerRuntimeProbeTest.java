package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import java.io.File;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Runtime probe: which collector data sources are reachable inside the unidbg iOS 16.0.0 Grace
 * environment, and what do they currently return.
 *
 * <p>Preconditions: local IPA at {@code research/豆包-16.0.0.ipa} (override with -Dipa.path=...).
 * Run: sh ./mvnw test -Dmaven.test.skip=false -Dtest=BadgerRuntimeProbeTest
 */
class BadgerRuntimeProbeTest {
    private static final String DEFAULT_IPA = "research/\u8c46\u5305-16.0.0.ipa";

    @Test
    void probeCollectorSources() throws Exception {
        File ipaFile = new File(System.getProperty("ipa.path", DEFAULT_IPA));
        Assumptions.assumeTrue(ipaFile.isFile(),
            "Skip BadgerRuntimeProbeTest (IPA not found: " + ipaFile.getAbsolutePath() + ")");
        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);
        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            Emulator<DarwinFileIO> emu = engine.ensureEmulatorLoaded();
            if (emu == null) {
                throw new IllegalStateException("Emulator failed to load");
            }
            Method execMethod =
                    GraceIpaEngine.class.getDeclaredMethod(
                            "executeOnEmulatorThread", String.class, Callable.class);
            execMethod.setAccessible(true);
            execMethod.invoke(engine, "RuntimeProbe", (Callable<Void>) () -> {
                ObjC objc = ObjC.getInstance(emu);
                dumpModules(emu);
                lookupReport(objc,
                        "TTNetworkManager",
                        "TTAccountSettingManager",
                        "UcKmLDIQJOfnwibvJ7Gb0YFj0X74",
                        "HwDLUgiDdcaDRdJzDMmv52P4ddgd",
                        "BDSecTee",
                        "BDSecTeeInput",
                        "BDSecTeeResult",
                        "CTTelephonyNetworkInfo",
                        "CTCarrier",
                        "CMMotionManager",
                        "CMLogItem",
                        "CMAccelerometerData",
                        "UIDevice",
                        "NSProcessInfo");
                probeNetwork(objc);
                probeCarrier(objc);
                probeSensorSettings(objc);
                probeTee(objc);
                probeDevice(objc);
                return null;
            });
        }
    }

    private static void dumpModules(Emulator<DarwinFileIO> emu) {
        Collection<Module> modules = emu.getMemory().getLoadedModules();
        System.out.println("[PROBE] loaded modules=" + (modules == null ? 0 : modules.size()));
        if (modules != null) {
            for (Module m : modules) {
                System.out.println("[PROBE]   module " + m.name);
            }
        }
    }

    private static void lookupReport(ObjC objc, String... classNames) {
        for (String name : classNames) {
            try {
                ObjcClass cls = objc.lookUpClass(name);
                if (cls == null) {
                    System.out.println("[PROBE] class " + name + " = <null>");
                    continue;
                }
                System.out.println("[PROBE] class " + name + " = " + cls.getName()
                        + " @0x" + Long.toHexString(com.github.unidbg.pointer.UnidbgPointer.nativeValue(cls.getPointer())));
            } catch (Throwable t) {
                System.out.println("[PROBE] class " + name + " threw " + t);
            }
        }
    }

    private static void probeNetwork(ObjC objc) {
        try {
            ObjcClass cls = objc.lookUpClass("TTNetworkManager");
            if (cls == null) {
                System.out.println("[PROBE-NET] TTNetworkManager missing");
                return;
            }
            ObjcObject inst = cls.callObjc("shareInstance");
            System.out.println("[PROBE-NET] shareInstance=" + desc(inst));
            if (inst == null) {
                return;
            }
            System.out.println("[PROBE-NET] publicIPv4List=" + desc(inst.callObjc("publicIPv4List")));
            System.out.println("[PROBE-NET] publicIPv6List=" + desc(inst.callObjc("publicIPv6List")));
        } catch (Throwable t) {
            System.out.println("[PROBE-NET] threw " + t);
        }
    }

    private static void probeCarrier(ObjC objc) {
        try {
            ObjcClass cls = objc.lookUpClass("UcKmLDIQJOfnwibvJ7Gb0YFj0X74");
            if (cls != null) {
                System.out.println("[PROBE-CT] carrierType=" + cls.callObjcLong("carrierType"));
            }
        } catch (Throwable t) {
            System.out.println("[PROBE-CT] carrierType threw " + t);
        }
        try {
            ObjcClass tel = objc.lookUpClass("CTTelephonyNetworkInfo");
            if (tel == null) {
                System.out.println("[PROBE-CT] CTTelephonyNetworkInfo missing");
                return;
            }
            ObjcObject info = tel.callObjc("alloc");
            info = info == null ? null : info.callObjc("init");
            System.out.println("[PROBE-CT] CTTelephonyNetworkInfo=" + desc(info));
            if (info != null) {
                System.out.println("[PROBE-CT] serviceSubscriberCellularProviders="
                        + desc(info.callObjc("serviceSubscriberCellularProviders")));
            }
        } catch (Throwable t) {
            System.out.println("[PROBE-CT] telephony threw " + t);
        }
    }

    private static void probeSensorSettings(ObjC objc) {
        try {
            ObjcClass cls = objc.lookUpClass("TTAccountSettingManager");
            if (cls == null) {
                System.out.println("[PROBE-SENSOR] TTAccountSettingManager missing");
                return;
            }
            ObjcObject inst = cls.callObjc("shareInstance");
            if (inst == null) {
                inst = cls.callObjc("defaultManager");
            }
            System.out.println("[PROBE-SENSOR] manager=" + desc(inst));
            if (inst == null) {
                return;
            }
            System.out.println("[PROBE-SENSOR] sensorMaxSampleSize="
                    + inst.callObjcLong("sensorMaxSampleSize"));
            System.out.println("[PROBE-SENSOR] sensorSampleDelay="
                    + inst.callObjcLong("sensorSampleDelay"));
            System.out.println("[PROBE-SENSOR] sensorTimeout=" + inst.callObjcLong("sensorTimeout"));
        } catch (Throwable t) {
            System.out.println("[PROBE-SENSOR] threw " + t);
        }
        try {
            ObjcClass cm = objc.lookUpClass("CMMotionManager");
            if (cm == null) {
                System.out.println("[PROBE-SENSOR] CMMotionManager missing");
                return;
            }
            ObjcObject mgr = cm.callObjc("alloc");
            mgr = mgr == null ? null : mgr.callObjc("init");
            System.out.println("[PROBE-SENSOR] CMMotionManager=" + desc(mgr));
            if (mgr != null) {
                System.out.println("[PROBE-SENSOR] isAccelerometerAvailable="
                        + mgr.callObjcLong("isAccelerometerAvailable"));
                System.out.println("[PROBE-SENSOR] isGyroAvailable="
                        + mgr.callObjcLong("isGyroAvailable"));
            }
        } catch (Throwable t) {
            System.out.println("[PROBE-SENSOR] motion threw " + t);
        }
    }

    private static void probeTee(ObjC objc) {
        try {
            ObjcClass cls = objc.lookUpClass("BDSecTee");
            if (cls == null) {
                System.out.println("[PROBE-TEE] BDSecTee missing");
                return;
            }
            ObjcObject res = cls.callObjc("verifySignWithPublicKey:", new Object[]{null});
            System.out.println("[PROBE-TEE] verifySign(nil)=" + desc(res));
        } catch (Throwable t) {
            System.out.println("[PROBE-TEE] threw " + t);
        }
    }

    private static void probeDevice(ObjC objc) {
        try {
            ObjcClass dev = objc.lookUpClass("UIDevice");
            if (dev == null) {
                System.out.println("[PROBE-DEV] UIDevice missing");
                return;
            }
            ObjcObject cur = dev.callObjc("currentDevice");
            System.out.println("[PROBE-DEV] currentDevice=" + desc(cur));
            if (cur != null) {
                System.out.println("[PROBE-DEV] model=" + desc(cur.callObjc("model")));
                System.out.println("[PROBE-DEV] systemVersion=" + desc(cur.callObjc("systemVersion")));
                System.out.println("[PROBE-DEV] name=" + desc(cur.callObjc("name")));
            }
        } catch (Throwable t) {
            System.out.println("[PROBE-DEV] threw " + t);
        }
        try {
            ObjcClass pi = objc.lookUpClass("NSProcessInfo");
            if (pi != null) {
                ObjcObject info = pi.callObjc("processInfo");
                System.out.println("[PROBE-DEV] NSProcessInfo=" + desc(info));
                if (info != null) {
                    System.out.println("[PROBE-DEV] physicalMemory="
                            + info.callObjcLong("physicalMemory"));
                    System.out.println("[PROBE-DEV] processorCount="
                            + info.callObjcLong("processorCount"));
                }
            }
        } catch (Throwable t) {
            System.out.println("[PROBE-DEV] processinfo threw " + t);
        }
    }

    private static String desc(ObjcObject obj) {
        if (obj == null) {
            return "<null>";
        }
        try {
            return "0x" + Long.toHexString(com.github.unidbg.pointer.UnidbgPointer.nativeValue(obj.getPointer()))
                    + " [" + obj.getDescription() + "]";
        } catch (Throwable t) {
            return "<desc-error " + t + ">";
        }
    }
}
