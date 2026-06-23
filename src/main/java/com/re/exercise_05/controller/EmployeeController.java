package com.re.exercise_05.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.Map;

@RestController
@RequestMapping("/api/employees")
public class EmployeeController {

    @GetMapping("/salary")
    public ResponseEntity<?> getSalary(Principal principal) {
        return ResponseEntity.ok(Map.of(
            "username", principal.getName(),
            "salary", "$5000",
            "currency", "USD",
            "message", "Salary details fetched successfully"
        ));
    }

    @GetMapping("/contract")
    public ResponseEntity<?> getContract(Principal principal) {
        return ResponseEntity.ok(Map.of(
            "username", principal.getName(),
            "contractType", "Full-time Permanent",
            "department", "Engineering",
            "message", "Contract details fetched successfully"
        ));
    }
}
