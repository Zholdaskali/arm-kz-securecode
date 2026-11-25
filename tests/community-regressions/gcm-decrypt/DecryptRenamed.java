import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class DecryptRenamed { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { Cipher worker = Cipher.getInstance("AES/GCM/NoPadding"); worker.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv)); worker.doFinal(data); } }
