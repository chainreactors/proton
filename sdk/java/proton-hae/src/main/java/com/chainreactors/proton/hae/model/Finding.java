package com.chainreactors.proton.hae.model;

import java.util.Collections;
import java.util.List;

public final class Finding {

    private final String templateId;
    private final String templateName;
    private final String severity;
    private final boolean matched;
    private final boolean extracted;
    private final List<Event> events;
    private final String filePath;
    private final String cls;

    public Finding(String templateId, String templateName, String severity,
                   boolean matched, boolean extracted, List<Event> events,
                   String filePath, String cls) {
        this.templateId = templateId;
        this.templateName = templateName;
        this.severity = severity;
        this.matched = matched;
        this.extracted = extracted;
        this.events = events != null ? Collections.unmodifiableList(events) : Collections.emptyList();
        this.filePath = filePath;
        this.cls = cls;
    }

    public String getTemplateId()   { return templateId; }
    public String getTemplateName() { return templateName; }
    public String getSeverity()     { return severity; }
    public boolean isMatched()      { return matched; }
    public boolean isExtracted()    { return extracted; }
    public List<Event> getEvents()  { return events; }
    public String getFilePath()     { return filePath; }
    public String getCls()          { return cls; }

    public static final class Event {
        private final String type;
        private final String name;
        private final String rule;
        private final String value;
        private final int line;
        private final int offset;

        public Event(String type, String name, String rule, String value, int line, int offset) {
            this.type = type;
            this.name = name;
            this.rule = rule;
            this.value = value;
            this.line = line;
            this.offset = offset;
        }

        public String getType()  { return type; }
        public String getName()  { return name; }
        public String getRule()  { return rule; }
        public String getValue() { return value; }
        public int getLine()     { return line; }
        public int getOffset()   { return offset; }
    }
}
