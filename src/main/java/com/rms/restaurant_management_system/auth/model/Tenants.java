package com.rms.restaurant_management_system.auth.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "tenants")
@Getter @Setter @AllArgsConstructor @NoArgsConstructor
public class Tenants {
    @Id
    @Column(name = "tenant_id", nullable = false, updatable = false)
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_name", nullable = false)
    private String tenantName;

    @Column(name = "is_enabled")
    private boolean isEnabled = false;

    @Column(name = "created_at")
    private Instant createdAt;

    @Column(name = "updated_at")
    private Instant updatedAt;

    @OneToMany(mappedBy = "tenant", fetch = FetchType.LAZY)
    private Set<Membership> memberships = new HashSet<>();

    @PrePersist
    protected void onCreated() {
        Instant now = Instant.now();
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Tenants tenants)) return false;
        return id != null && id.equals(tenants.getId());
    }

    @Override
    public int hashCode() {
        return getClass().hashCode();
    }
}