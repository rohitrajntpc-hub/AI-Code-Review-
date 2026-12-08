# Data model

```mermaid
erDiagram
    USERS ||--o{ REFRESH_TOKENS : owns
    USERS ||--o{ REVIEWS : submits
    USERS {
        string id PK
        string email UK
        string password_hash
        datetime created_at
    }
    REFRESH_TOKENS {
        string digest PK
        string user_id FK
        datetime expires_at
    }
    REVIEWS {
        string id PK
        string user_id FK
        string title
        string filename
        string analyzer_suffix
        string language
        text code
        string status
        int score
        string highest_severity
        json severity_counts
        json result
        string error
        datetime created_at
    }
```

The immutable review result contains normalized findings, coverage, subscores,
explanations, and test drafts. Dashboard aggregation reads a separate compact
severity-count column. History uses owner/date, owner/language/date, and
owner/severity/date indexes. Refresh tokens are stored by digest and rotated
atomically. PostgreSQL foreign keys cascade when a user is removed through
database administration. User-facing deletion operates on individual reviews.

A review can store a JavaScript parser suffix inferred from upload metadata.
Reports retain the uploaded filename. Older review rows need no parser hint.
