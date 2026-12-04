package com.cdac.api.repository;

import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID>, JpaSpecificationExecutor<User> {

    /** Pass a lower-cased email: auth.users.email is stored lower-case. */
    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    boolean existsByRole(Role role);

    /** Enabled accounts with this role; guards against removing the last enabled ADMIN. */
    long countByRoleAndEnabledTrue(Role role);

    Page<User> findByRole(Role role, Pageable pageable);

    /** For other services' name search (internal API): ids of users with this role whose name contains q. */
    @Query("""
            select u.id from User u
            where u.role = :role and lower(u.fullName) like lower(concat('%', :q, '%'))
            order by u.fullName
            limit 500
            """)
    List<UUID> searchIdsByRoleAndName(@Param("role") Role role, @Param("q") String q);
}
