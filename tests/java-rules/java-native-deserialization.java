// Synthetic scanner fixtures only. Never build or execute.
import java.io.ObjectInputStream;
class RuleExample {
    void positive(ObjectInputStream stream) throws Exception {
        // ruleid: java-native-deserialization
        stream.readObject();
    }
    void negative(ObjectInputStream stream) throws Exception {
        // ok: java-native-deserialization
        stream.readUTF();
    }
}
