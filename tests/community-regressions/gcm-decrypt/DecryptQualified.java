import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class DecryptQualified { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { javax.crypto.Cipher worker = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); worker.init(javax.crypto.Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv)); worker.doFinal(data); } }
