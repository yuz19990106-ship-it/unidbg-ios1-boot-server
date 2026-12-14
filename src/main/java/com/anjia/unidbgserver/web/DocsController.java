package com.anjia.unidbgserver.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * 本地接口文档与调试台入口路由：将 {@code /} 与 {@code /docs} 转发至静态文档页面。
 */
@Controller
public class DocsController {

    @GetMapping({"/", "/docs", "/docs/"})
    public String docsHome() {
        return "forward:/docs/index.html";
    }
}
