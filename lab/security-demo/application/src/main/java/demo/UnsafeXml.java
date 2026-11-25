package demo;
public class UnsafeXml {
    // XML-01: explicit re-enabling of document type declarations.
    public org.w3c.dom.Document parse(java.io.InputStream input) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        return factory.newDocumentBuilder().parse(input);
    }
}
