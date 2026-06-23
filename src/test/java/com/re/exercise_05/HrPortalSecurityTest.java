package com.re.exercise_05;

import com.re.exercise_05.controller.AuthController;
import com.re.exercise_05.entity.User;
import com.re.exercise_05.exception.TokenRevokedException;
import com.re.exercise_05.repository.RefreshTokenRepository;
import com.re.exercise_05.repository.UserRepository;
import com.re.exercise_05.security.JwtAuthenticationEntryPoint;
import com.re.exercise_05.security.JwtAuthenticationFilter;
import com.re.exercise_05.security.JwtTokenProvider;
import com.re.exercise_05.service.AuthService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class HrPortalSecurityTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Autowired
    private JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;

    @Autowired
    private AuthService authService;

    @Autowired
    private AuthController authController;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();

        // Create standard test user
        User employee = User.builder()
                .username("john_doe")
                .password(passwordEncoder.encode("password123"))
                .role("ROLE_EMPLOYEE")
                .active(true)
                .build();
        userRepository.save(employee);
    }

    private String generateExpiredToken(String username) {
        SecretKey key = Keys.hmacShaKeyFor("superSecretKeyForJavaWebServiceSession19Exercise05HRPortalSystem".getBytes(StandardCharsets.UTF_8));
        return Jwts.builder()
                .subject(username)
                .issuedAt(new Date(System.currentTimeMillis() - 100000))
                .expiration(new Date(System.currentTimeMillis() - 50000))
                .signWith(key)
                .compact();
    }

    @Test
    void testSuccessfulAuthenticationFlow() {
        // 1. Perform Login
        ResponseEntity<?> loginResponse = authController.login(Map.of("username", "john_doe", "password", "password123"));
        assertEquals(200, loginResponse.getStatusCode().value());
        
        Map<?, ?> responseMap = (Map<?, ?>) loginResponse.getBody();
        assertNotNull(responseMap);
        String accessToken = (String) responseMap.get("accessToken");
        String refreshToken = (String) responseMap.get("refreshToken");
        assertNotNull(accessToken);
        assertNotNull(refreshToken);

        // 2. Validate Token using JwtTokenProvider
        assertTrue(tokenProvider.validateToken(accessToken));
        assertEquals("john_doe", tokenProvider.getUsernameFromToken(accessToken));

        // 3. Refresh Access Token using valid Refresh Token
        ResponseEntity<?> refreshResponse = authController.refresh(Map.of("refreshToken", refreshToken));
        assertEquals(200, refreshResponse.getStatusCode().value());
        Map<?, ?> refreshMap = (Map<?, ?>) refreshResponse.getBody();
        assertNotNull(refreshMap);
        assertNotNull(refreshMap.get("accessToken"));
    }

    @Test
    void testEdgeCase1ExpiredAccessToken() throws ServletException, IOException {
        // Generate an expired access token
        String expiredToken = generateExpiredToken("john_doe");

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + expiredToken);
        MockHttpServletResponse response = new MockHttpServletResponse();
        
        // Mock chain to capture execution
        FilterChain filterChain = (req, res) -> {};

        // Execute filter
        jwtAuthenticationFilter.doFilter(request, response, filterChain);

        // Verify request attribute captures the expired exception
        assertEquals("expired", request.getAttribute("exception"));

        // Verify JwtAuthenticationEntryPoint formats it as 401 with clean JSON
        jwtAuthenticationEntryPoint.commence(request, response, null);
        assertEquals(401, response.getStatus());
        String content = response.getContentAsString();
        assertTrue(content.contains("Access Token has expired"));
        assertTrue(content.contains("401"));
    }

    @Test
    void testEdgeCase2RevokedRefreshToken() {
        // 1. Perform login to get tokens
        ResponseEntity<?> loginResponse = authController.login(Map.of("username", "john_doe", "password", "password123"));
        Map<?, ?> responseMap = (Map<?, ?>) loginResponse.getBody();
        assertNotNull(responseMap);
        String refreshToken = (String) responseMap.get("refreshToken");

        // 2. Revoke the Refresh Token
        ResponseEntity<?> revokeResponse = authController.revoke(Map.of("refreshToken", refreshToken));
        assertEquals(200, revokeResponse.getStatusCode().value());

        // 3. Attempt to refresh with the revoked token (Hacker scenario)
        // Verify that the service throws TokenRevokedException
        assertThrows(TokenRevokedException.class, () -> authService.refresh(refreshToken));
    }

    @Test
    void testEdgeCase3InvalidOrTamperedToken() throws ServletException, IOException {
        String tamperedToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huX2RvZSJ9.invalidSignatureContent";

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + tamperedToken);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = (req, res) -> {};

        // Execute filter
        jwtAuthenticationFilter.doFilter(request, response, filterChain);

        // Verify exception is captured as invalid
        assertEquals("invalid", request.getAttribute("exception"));

        // Verify entry point formats it as 401 JSON
        jwtAuthenticationEntryPoint.commence(request, response, null);
        assertEquals(401, response.getStatus());
        String content = response.getContentAsString();
        assertTrue(content.contains("Invalid or tampered token"));
    }

    @Test
    void testDeactivatedUserSessionBlocking() throws ServletException, IOException {
        // 1. Perform login to get token
        ResponseEntity<?> loginResponse = authController.login(Map.of("username", "john_doe", "password", "password123"));
        Map<?, ?> responseMap = (Map<?, ?>) loginResponse.getBody();
        assertNotNull(responseMap);
        String accessToken = (String) responseMap.get("accessToken");

        // 2. Admin deactivates the user (Panic Button)
        User user = userRepository.findByUsername("john_doe").orElseThrow();
        user.setActive(false);
        userRepository.save(user);

        // 3. Try filter validation using the active token
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + accessToken);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = (req, res) -> {};

        jwtAuthenticationFilter.doFilter(request, response, filterChain);

        // Verify exception captured as deactivated
        assertEquals("deactivated", request.getAttribute("exception"));

        // Verify entry point response
        jwtAuthenticationEntryPoint.commence(request, response, null);
        assertEquals(401, response.getStatus());
        String content = response.getContentAsString();
        assertTrue(content.contains("User account has been deactivated"));
    }
}
