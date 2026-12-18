# UPI Shield Entity-Relationship Diagram

The editable Mermaid definitions below are the canonical diagrams.

## PostgreSQL relational model

```mermaid
erDiagram
    ANALYST_USER {
        int id PK
        string email UK
        string password_hash
        string full_name
        string mobile_number
        string account_type
        string academic_session
        string institution
        string department
        string course
        string study_year
        string student_id_document
        string employer
        string job_title
        string employment_type
        string employee_id
        bool is_verified
        datetime verified_at
        int login_count
        datetime last_login_at
        datetime created_at
    }

    EMAIL_VERIFICATION_TOKEN {
        int id PK
        string token_hash UK
        int user_id FK
        datetime expires_at
        datetime issued_at
    }

    PASSWORD_RESET_TOKEN {
        int id PK
        string token_hash UK
        int user_id FK
        datetime expires_at
        datetime issued_at
    }

    ANALYST_SESSION {
        int id PK
        string token_hash UK
        int user_id FK
        datetime expires_at
    }

    ACTIVITY_EVENT {
        int id PK
        int user_id FK
        string event_type
        json event_metadata
        datetime created_at
    }

    DETECTION_RECORD {
        int id PK
        string url
        string brand
        float score
        string verdict
        string screenshot
        string dom
        json signals
        json evidence
        datetime created_at
    }

    THREAT_INTEL_RECORD {
        int id PK
        string indicator_id UK
        string indicator_type
        text indicator
        string source
        float confidence
        datetime first_seen
        datetime last_seen
        text tags
    }

    ANALYST_USER ||--o{ EMAIL_VERIFICATION_TOKEN : "has"
    ANALYST_USER ||--o| PASSWORD_RESET_TOKEN : "has"
    ANALYST_USER ||--o{ ANALYST_SESSION : "opens"
    ANALYST_USER o|--o{ ACTIVITY_EVENT : "creates"
```

## Important cardinalities

- One `AnalystUser` can have many email verification tokens.
- One `AnalystUser` can have at most one active password reset token record.
- One `AnalystUser` can have many analyst sessions.
- An activity event may belong to a user, or may remain in the log after the
  user relationship is removed.
- Detection records and threat-intelligence records are independent application
  records; they do not have direct SQL foreign keys in the current schema.
