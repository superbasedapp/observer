import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

class Preview {
    RestTemplate rest = new RestTemplate();
    String backend;

    String fetch(HttpServletRequest request) throws Exception {
        // ruleid: java.ssrf-request-url
        URL u = new URL(request.getParameter("url"));
        // ok: java.ssrf-request-url
        URL v = new URL("https://api.example.com/search?q=" + URLEncoder.encode(request.getParameter("q"), StandardCharsets.UTF_8));
        return u.toString() + v;
    }

    String hook(@RequestParam String callback) {
        // ruleid: java.ssrf-request-url
        String a = rest.getForObject(callback, String.class);
        // ok: java.ssrf-request-url
        String b = rest.getForObject("https://api.example.com/users/" + callback, String.class);
        // ok: java.ssrf-request-url
        URI c = URI.create("https://api.example.com/status");
        return a + b + c;
    }

    // Parsing and opening the address in one expression.
    InputStream feed(HttpServletRequest request) throws Exception {
        // ruleid: java.ssrf-request-url
        return new URL(request.getParameter("feed")).openStream();
    }

    InputStream image(HttpServletRequest request) throws Exception {
        // ruleid: java.ssrf-request-url
        return new URI(request.getParameter("src")).normalize().toURL().openStream();
    }

    // The address is parsed only to read or tidy a part of it; nothing is fetched.
    boolean sameHost(HttpServletRequest request) throws Exception {
        // ok: java.ssrf-request-url
        String host = new URI(request.getParameter("next")).getHost();
        // ok: java.ssrf-request-url
        String path = new URI(request.getRequestURI()).normalize().getPath();
        return host.equals("example.com") && path.startsWith("/app");
    }

    // The request path seeds a URI builder that sets its own host; the parse
    // itself fetches nothing.
    String forwardTo(HttpServletRequest request) {
        // ok: java.ssrf-request-url
        return UriComponentsBuilder.fromUri(URI.create(request.getRequestURI())).host("primary.internal").toUriString();
    }

    // A number cannot carry a host name.
    String item(@PathVariable Long id) {
        // ok: java.ssrf-request-url
        return rest.getForObject(backend + "/items/" + id, String.class);
    }

    URL page(HttpServletRequest request) throws Exception {
        // ok: java.ssrf-request-url
        return new URL(backend + "/pages/" + Integer.parseInt(request.getParameter("page")));
    }
}
