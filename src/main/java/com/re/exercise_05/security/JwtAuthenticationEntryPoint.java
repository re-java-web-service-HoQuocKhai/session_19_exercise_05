package com.re.exercise_05.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException authException)
            throws IOException {
        
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        
        String exceptionAttr = (String) request.getAttribute("exception");
        String message = "Unauthorized access";
        int status = HttpServletResponse.SC_UNAUTHORIZED;

        if ("expired".equals(exceptionAttr)) {
            message = "Access Token has expired";
        } else if ("invalid".equals(exceptionAttr)) {
            message = "Invalid or tampered token";
        } else if ("deactivated".equals(exceptionAttr)) {
            message = "User account has been deactivated";
        }

        response.setStatus(status);
        String json = String.format("{\"error\":\"%s\",\"status\":%d}", message, status);
        response.getWriter().write(json);
    }
}

