package com.chainreactors.proton.hae.model;

import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class MatchResult {

    private final String name;
    private final String color;
    private final List<String> data;
    private final String scope;
    private final int count;

    public MatchResult(String name, String color, List<String> data, String scope, int count) {
        this.name = name;
        this.color = color;
        this.data = data != null ? Collections.unmodifiableList(data) : Collections.emptyList();
        this.scope = scope;
        this.count = count;
    }

    public String getName()       { return name; }
    public String getColor()      { return color; }
    public List<String> getData() { return data; }
    public String getScope()      { return scope; }
    public int getCount()         { return count; }

    @Override
    public String toString() {
        return "MatchResult{name='" + name + "', color='" + color +
               "', data=" + data + ", scope='" + scope + "', count=" + count + "}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof MatchResult)) return false;
        MatchResult that = (MatchResult) o;
        return count == that.count &&
               Objects.equals(name, that.name) &&
               Objects.equals(color, that.color) &&
               Objects.equals(data, that.data) &&
               Objects.equals(scope, that.scope);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, color, data, scope, count);
    }
}
