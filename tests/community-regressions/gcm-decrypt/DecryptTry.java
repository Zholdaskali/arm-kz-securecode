import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class DecryptTry { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { try { Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv)); c.doFinal(data); } catch (Exception e) { throw e; } } }
