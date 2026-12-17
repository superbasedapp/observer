import com.fasterxml.jackson.databind.ObjectMapper;
import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.AnyTypePermission;
import com.thoughtworks.xstream.security.NoTypePermission;
import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.LoaderOptions;
import org.springframework.security.jackson2.SecurityJackson2Modules;

class Loader {
    Object load(InputStream in, String doc) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        // ruleid: java.unsafe-deserialization
        Object a = ois.readObject();
        // ruleid: java.unsafe-deserialization
        Object b = new XMLDecoder(in).readObject();
        // ruleid: java.unsafe-deserialization
        Object c = new Yaml().load(doc);
        ObjectMapper m = new ObjectMapper();
        // ruleid: java.unsafe-deserialization
        m.enableDefaultTyping();
        // ok: java.unsafe-deserialization
        Object d = new Yaml(new SafeConstructor(new LoaderOptions())).load(doc);
        // ok: java.unsafe-deserialization
        Object e = m.readValue(doc, Object.class);
        return new Object[]{a, b, c, d, e};
    }

    Object filtered(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(info -> java.io.ObjectInputFilter.Status.REJECTED);
        // ok: java.unsafe-deserialization
        return ois.readObject();
    }

    Object fromResource(InputStream in) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(in)) {
            // ruleid: java.unsafe-deserialization
            return ois.readObject();
        }
    }

    Object fromCaller(ObjectInputStream ois) throws Exception {
        // ruleid: java.unsafe-deserialization
        return ois.readObject();
    }

    Object validating(InputStream in) throws Exception {
        ObjectInputStream ois = new ValidatingObjectInputStream(in);
        // ok: java.unsafe-deserialization
        return ois.readObject();
    }

    Object withClassFilter(InputStream in, ClassLoader loader) throws Exception {
        ObjectInputStream ois = new ObjectInputStreamEx(in, loader, ClassFilter.DEFAULT);
        // ok: java.unsafe-deserialization
        return ois.readObject();
    }

    Object checkedClasses(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
                if (!desc.getName().startsWith("com.example.")) {
                    throw new IOException("class not allowed");
                }
                return super.resolveClass(desc);
            }
        };
        // ok: java.unsafe-deserialization
        return ois.readObject();
    }

    Object copy(Object value) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        new ObjectOutputStream(bytes).writeObject(value);
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()));
        // ok: java.unsafe-deserialization
        return ois.readObject();
    }

    Object copyInline(Object value) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        new ObjectOutputStream(bytes).writeObject(value);
        // ok: java.unsafe-deserialization
        return new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray())).readObject();
    }

    Object fromBytes(byte[] data) throws Exception {
        // ruleid: java.unsafe-deserialization
        return new ObjectInputStream(new ByteArrayInputStream(data)).readObject();
    }

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        // ok: java.unsafe-deserialization
        Object state = in.readObject();
    }

    void springSecurityTyping(ObjectMapper mapper) {
        // ok: java.unsafe-deserialization
        SecurityJackson2Modules.enableDefaultTyping(mapper);
    }
}

class AllowListedXml {
    private final XStream xstream = create();

    private static XStream create() {
        XStream x = new XStream();
        x.addPermission(NoTypePermission.NONE);
        x.allowTypes(new Class[] {String.class});
        return x;
    }

    Object read(String xml) {
        // ok: java.unsafe-deserialization
        return xstream.fromXML(xml);
    }
}

class OpenXml {
    private final XStream xstream = new XStream();

    OpenXml() {
        xstream.addPermission(AnyTypePermission.ANY);
    }

    Object read(String xml) {
        // ruleid: java.unsafe-deserialization
        return xstream.fromXML(xml);
    }
}
