create table users (
    id uuid primary key,
    keycloak_id varchar(255) not null unique,
    email varchar(255),
    username varchar(255),
    display_name varchar(255),
    created_at timestamp not null,
    updated_at timestamp not null,
    last_login_at timestamp
);

create table projects (
    id uuid primary key,
    name varchar(255) not null,
    description text,
    owner_id uuid not null references users(id),
    mode varchar(50) not null,
    created_at timestamp not null,
    updated_at timestamp not null
);

create table project_members (
    id uuid primary key,
    project_id uuid not null references projects(id),
    user_id uuid not null references users(id),
    role varchar(50) not null,
    created_at timestamp not null,
    updated_at timestamp not null,
    constraint uk_project_user unique (project_id, user_id)
);

create table audit_logs (
    id uuid primary key,
    user_id uuid references users(id),
    project_id uuid references projects(id),
    action varchar(100) not null,
    details text,
    ip_address varchar(100),
    user_agent text,
    created_at timestamp not null
);
