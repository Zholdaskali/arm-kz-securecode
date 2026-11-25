package demo;
import javax.servlet.http.HttpServletRequest;
public class DeserializationQualifiedGap {
    // GAP-DESER-FQ: native Java objects reconstructed from HTTP input.
    public CustomerDto load(HttpServletRequest request)
        throws IOException {

    ObjectMapper mapper = new ObjectMapper();

    return mapper.readValue(
        request.getInputStream(),
        CustomerDto.class
    );
}
}
