/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** Pruebas negativas del restablecimiento de contraseñas: el sistema rechaza lo que debe rechazar. */
class AdminControllerSecurityTest extends LessonTest {

  private static final String RESET = "/service/admin/users/{username}/reset-password";
  private static final WebGoatUser ADMIN =
      new WebGoatUser("webgoat-admin", "password", WebGoatUser.ROLE_ADMIN);
  private static final WebGoatUser USUARIO =
      new WebGoatUser("usuario-a", "password", WebGoatUser.ROLE_USER);

  @MockitoBean private UserService userService;

  @BeforeEach
  void activarSeguridad() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  @Test
  void peticionSinSesionEsRechazada() throws Exception {
    mockMvc
        .perform(
            post(RESET, "usuario-b").with(anonymous()).header("x-requested-with", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userService, never()).resetPassword(any(), any());
  }

  @Test
  void usuarioSinRolAdminNoPuedeRestablecerLaClaveDeOtro() throws Exception {
    mockMvc
        .perform(post(RESET, "usuario-b").with(user(USUARIO)))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(any(), any());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<script>alert(1)",
        "USUARIO-B",
        "usuario-con-un-nombre-mucho-mas-largo-de-lo-permitido"
      })
  void nombreDeUsuarioInvalidoEsRechazado(String username) throws Exception {
    mockMvc.perform(post(RESET, username).with(user(ADMIN))).andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(any(), any());
  }

  @Test
  void errorInternoNoExponeDetalles() throws Exception {
    doThrow(new IllegalStateException("fallo en BD"))
        .when(userService)
        .resetPassword(eq("usuario-b"), anyString());

    mockMvc
        .perform(post(RESET, "usuario-b").with(user(ADMIN)))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))));
  }
}
