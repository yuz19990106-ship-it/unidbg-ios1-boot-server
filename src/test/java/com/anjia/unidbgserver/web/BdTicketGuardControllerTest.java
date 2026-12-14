package com.anjia.unidbgserver.web;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** 纯单元测试，无需 IPA / 设备 / 真实 App Attest 运行时。锁定缺口契约：不伪造任何材料。 */
class BdTicketGuardControllerTest {

    @Test
    void material_reportsGap501WithoutFabricatedValues() throws Exception {
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new BdTicketGuardController()).build();
        mvc.perform(post("/api/bd-ticket-guard/material")
                .contentType("application/json")
                .content("{\"device_id\":\"1001\"}"))
            .andExpect(status().isNotImplemented())
            .andExpect(jsonPath("$.success").value(false))
            .andExpect(jsonPath("$.available").value(false))
            .andExpect(jsonPath("$.status").value("unavailable_no_native_app_attest"))
            .andExpect(jsonPath("$.device_id").value("1001"))
            // 关键：headers / material 恒为空，绝不返回伪造 cert/sn/签名
            .andExpect(jsonPath("$.headers").isEmpty())
            .andExpect(jsonPath("$.material").isEmpty())
            .andExpect(jsonPath("$.material_fields").value(org.hamcrest.Matchers.contains(
                "client_cert", "server_cert_sn", "req_sign_ree", "ree_public_key")))
            .andExpect(jsonPath("$.missing").value(not(empty())));
    }

    @Test
    void material_acceptsEmptyBody() throws Exception {
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new BdTicketGuardController()).build();
        mvc.perform(post("/api/bd-ticket-guard/material"))
            .andExpect(status().isNotImplemented())
            .andExpect(jsonPath("$.available").value(false))
            .andExpect(jsonPath("$.material").isEmpty())
            // 响应体不得出现 HAR 真机值或任何占位材料
            .andExpect(content().string(not(containsString("533240336124694022040808462028007165443034493949"))));
    }
}
