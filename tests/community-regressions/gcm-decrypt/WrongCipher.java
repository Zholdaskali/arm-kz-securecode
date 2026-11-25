import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class WrongCipher { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); Cipher other=Cipher.getInstance("AES/GCM/NoPadding"); other.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv)); c.init(Cipher.ENCRYPT_MODE,key,new GCMParameterSpec(128,iv)); } }
