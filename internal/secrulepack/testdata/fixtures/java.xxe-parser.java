import java.io.InputStream;
import java.io.StringReader;
import java.io.Writer;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import org.dom4j.io.SAXReader;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

class XmlLoader {
    Document load(InputStream in) throws Exception {
        // ruleid: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.parse(in);
    }

    Document loadInline(InputStream in) throws Exception {
        // ruleid: java.xxe-parser
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }

    Document loadSafe(InputStream in) throws Exception {
        // ok: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(in);
    }

    Object stream(InputStream in) throws Exception {
        // ruleid: java.xxe-parser
        XMLInputFactory xif = XMLInputFactory.newInstance();
        return xif.createXMLStreamReader(in);
    }

    Object streamSafe(InputStream in) throws Exception {
        // ok: java.xxe-parser
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        return xif.createXMLStreamReader(in);
    }

    Object sax(InputStream in) throws Exception {
        // ok: java.xxe-parser
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        return spf.newSAXParser();
    }

    Object transform() throws Exception {
        // ok: java.xxe-parser
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        return tf.newTransformer();
    }

    Object dom4j(InputStream in) throws Exception {
        // ruleid: java.xxe-parser
        SAXReader reader = new SAXReader();
        return reader.read(in);
    }

    Object dom4jSafe(InputStream in) throws Exception {
        SAXReader reader;
        // ok: java.xxe-parser
        reader = new SAXReader();
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return reader.read(in);
    }

    DocumentBuilderFactory factory() {
        // ruleid: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf;
    }

    void style(InputStream xml, Writer out) throws Exception {
        // ruleid: java.xxe-parser
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer t = tf.newTransformer();
        t.transform(new StreamSource(xml), new StreamResult(out));
    }

    Document emptyDocument() throws Exception {
        // ok: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.newDocument();
    }

    Document emptyDocumentInline() throws Exception {
        // ok: java.xxe-parser
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
    }

    void write(Document doc, Writer out) throws Exception {
        // ok: java.xxe-parser
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer t = tf.newTransformer();
        t.transform(new DOMSource(doc), new StreamResult(out));
    }

    void writeHeld(Document doc, Writer out) throws Exception {
        DOMSource source;
        // ok: java.xxe-parser
        TransformerFactory tf = TransformerFactory.newInstance();
        source = new DOMSource(doc);
        tf.newTransformer().transform(source, new StreamResult(out));
    }

    Document loadViaHelper(InputStream in) throws Exception {
        // ok: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        applyFeature(dbf, "http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(in);
    }

    Document loadSecureProcessing(InputStream in) throws Exception {
        // ok: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        return dbf.newDocumentBuilder().parse(in);
    }

    Document loadNoEntities(InputStream in) throws Exception {
        // ok: java.xxe-parser
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));
        return db.parse(in);
    }

    static void applyFeature(DocumentBuilderFactory dbf, String name, boolean on) throws Exception {
        dbf.setFeature(name, on);
    }

}

class SharedParser {
    private final DocumentBuilderFactory factory;

    SharedParser() {
        // ruleid: java.xxe-parser
        this.factory = DocumentBuilderFactory.newInstance();
    }

    Document load(InputStream in) throws Exception {
        return factory.newDocumentBuilder().parse(in);
    }
}
