import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import static org.springframework.hateoas.server.mvc.WebMvcLinkBuilder.linkTo;

class LoginServlet {
    void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String next = request.getParameter("next");
        // ruleid: java.open-redirect
        response.sendRedirect(next);
        // ok: java.open-redirect
        response.sendRedirect("/login?next=" + URLEncoder.encode(next, StandardCharsets.UTF_8));
        // ok: java.open-redirect
        response.sendRedirect("/items/" + request.getParameter("id"));
        // ruleid: java.open-redirect
        response.setHeader("Location", request.getParameter("to"));
    }
}

class AccountController {
    @GetMapping("/done")
    String done(@RequestParam String returnTo) {
        // ruleid: java.open-redirect
        return "redirect:" + returnTo;
    }

    @GetMapping("/orders/{id}")
    String order(@PathVariable String id) {
        // ok: java.open-redirect
        return "redirect:/orders/" + id;
    }
}

// The program's own values, not request input.
class Home {
    void go(HttpServletResponse response, String target) throws IOException {
        // ok: java.open-redirect
        response.sendRedirect(target);
    }
}

class ReturnTo {
    static final Set<String> ALLOWED_HOSTS = Set.of("app.example.org", "docs.example.org");

    void allowedHost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("target");
        String host = hostOf(target);
        if (ALLOWED_HOSTS.contains(host)) {
            // ok: java.open-redirect
            response.sendRedirect(target);
        } else {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
        }
    }

    void rejectOthers(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("target");
        String host = hostOf(target);
        if (!ALLOWED_HOSTS.contains(host)) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        // ok: java.open-redirect
        response.sendRedirect(target);
    }

    void wrongBranch(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("target");
        if (ALLOWED_HOSTS.contains(target)) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
        } else {
            // ruleid: java.open-redirect
            response.sendRedirect(target);
        }
    }

    void unrelatedCheck(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("target");
        if ("POST".equals(request.getMethod())) {
            // ruleid: java.open-redirect
            response.sendRedirect(target);
        }
    }

    void substring(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("target");
        if (target.contains("example.org")) {
            // ruleid: java.open-redirect
            response.sendRedirect(target);
        }
    }

    static String hostOf(String url) {
        int start = url.indexOf("//") + 2;
        int end = url.indexOf('/', start);
        return end < 0 ? url.substring(start) : url.substring(start, end);
    }

    void ownLink(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        URI link = linkTo(ItemController.class).slash(id).toUri();
        // ok: java.open-redirect
        response.sendRedirect(link.toString());
    }
}
