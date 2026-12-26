package ru.mtuci.coursemanagement;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import ru.mtuci.coursemanagement.model.Course;
import ru.mtuci.coursemanagement.repository.CourseRepository;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:securitytest;DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE")
@AutoConfigureMockMvc
class SecurityRegressionTests {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private CourseRepository courses;

    @Test
    void xxeIsRejected() throws Exception {
        String xml = "<?xml version=\"1.0\"?>"
                + "<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/hosts\">]>"
                + "<root>&xxe;</root>";

        mvc.perform(post("/api/xml/parse")
                        .contentType(MediaType.APPLICATION_XML)
                        .content(xml))
                .andExpect(status().isBadRequest());

        mvc.perform(post("/api/xml/parse")
                        .contentType(MediaType.APPLICATION_XML)
                        .content("<root>ok</root>"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok"));
    }

    @Test
    void ssrfToLoopbackIsRejected() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        try (ServerSocket server = new ServerSocket(0)) {
            Thread acceptor = new Thread(() -> {
                try (Socket s = server.accept()) {
                    hits.incrementAndGet();
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".getBytes());
                } catch (IOException ignored) {
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();

            String url = "http://127.0.0.1:" + server.getLocalPort() + "/data";
            mvc.perform(get("/api/proxy").param("targetUrl", url))
                    .andExpect(status().isBadRequest());
            mvc.perform(get("/api/courses/import").param("url", url))
                    .andExpect(status().isBadRequest());

            assertEquals(0, hits.get());
        }
    }

    @Test
    void sqlInjectionInSearchIsFixed() throws Exception {
        courses.save(new Course(null, "O'Reilly", "test", 1L));

        mvc.perform(get("/api/courses/search").param("title", "O'Reilly"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("O'Reilly")));
    }
}
