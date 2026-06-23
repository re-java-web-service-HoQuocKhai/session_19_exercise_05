package com.re.exercise_05.service;

import com.re.exercise_05.entity.RefreshToken;
import com.re.exercise_05.entity.User;
import com.re.exercise_05.exception.TokenExpiredException;
import com.re.exercise_05.exception.TokenNotFoundException;
import com.re.exercise_05.exception.TokenRevokedException;
import com.re.exercise_05.repository.RefreshTokenRepository;
import com.re.exercise_05.repository.UserRepository;
import com.re.exercise_05.security.JwtTokenProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Service
@Transactional
public class AuthService {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private PasswordEncoder passwordEncoder;

    public Map<String, String> login(String username, String password) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Invalid username or password"));

        if (!user.isActive()) {
            throw new RuntimeException("User account has been deactivated");
        }

        if (!passwordEncoder.matches(password, user.getPassword())) {
            throw new RuntimeException("Invalid username or password");
        }

        // Generate tokens
        String accessToken = jwtTokenProvider.generateAccessToken(username);
        
        RefreshToken refreshToken = RefreshToken.builder()
                .userId(user.getId())
                .token(UUID.randomUUID().toString())
                .revoked(false)
                // Refresh token expiration is set to 7 days
                .expiryDate(Instant.now().plusSeconds(7L * 24 * 60 * 60))
                .build();
        
        refreshTokenRepository.save(refreshToken);

        Map<String, String> response = new HashMap<>();
        response.put("accessToken", accessToken);
        response.put("refreshToken", refreshToken.getToken());
        return response;
    }

    public String refresh(String refreshTokenStr) {
        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenStr)
                .orElseThrow(() -> new TokenNotFoundException("Refresh Token not found"));

        // Check if token has been revoked
        if (refreshToken.isRevoked()) {
            throw new TokenRevokedException("Refresh Token has been revoked");
        }

        // Check if token is expired
        if (refreshToken.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(refreshToken);
            throw new TokenExpiredException("Refresh token expired");
        }

        User user = userRepository.findById(refreshToken.getUserId())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!user.isActive()) {
            throw new RuntimeException("User account has been deactivated");
        }

        // Return a new Access Token
        return jwtTokenProvider.generateAccessToken(user.getUsername());
    }

    public void revoke(String refreshTokenStr) {
        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenStr)
                .orElseThrow(() -> new TokenNotFoundException("Refresh Token not found"));

        refreshToken.setRevoked(true);
        refreshTokenRepository.save(refreshToken);
    }
}
