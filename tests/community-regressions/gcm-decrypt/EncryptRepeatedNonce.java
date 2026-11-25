import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class EncryptRepeatedNonce { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv)); c.doFinal(data); c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv)); c.doFinal(data); } }
