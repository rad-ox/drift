package com.example.app.web;

import com.example.app.service.CatalogService;
import java.util.List;

public final class CatalogController {
    private final CatalogService catalog;

    public CatalogController(CatalogService catalog) {
        this.catalog = catalog;
    }

    public List<String> listTitles() {
        return catalog.titles();
    }
}
