import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class EncryptWeakRandom { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { byte[] nonce=new byte[12]; new java.util.Random().nextBytes(nonce); Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE,key,new GCMParameterSpec(128,nonce)); c.doFinal(data); } }
