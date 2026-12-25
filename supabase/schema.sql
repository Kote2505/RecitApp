-- RecitApp Supabase Schema (Experimental / Free Tier Ready)
-- Run this once in your Supabase Dashboard -> SQL Editor -> New Query

create extension if not exists pgcrypto;

-- 1. App configuration (stores Teacher/Parent passcode hash; default: 'bravo')
create table if not exists public.app_config (
  key text primary key,
  value text not null,
  updated_at timestamptz not null default now()
);

insert into public.app_config (key, value)
values ('teacher_pin_hash', crypt('bravo', gen_salt('bf')))
on conflict (key) do nothing;

-- 2. Students (Name + Password only, no email required)
create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  display_name text not null,
  password_hash text not null,
  created_at timestamptz not null default now()
);

-- 3. Lesson Packs (same schemaVersion: 1 contract as JSON packs)
create table if not exists public.packs (
  id text primary key,
  title text not null,
  author text default '',
  language text not null default 'fr-FR',
  dir text not null default 'ltr',
  level text default '',
  settings jsonb not null default '{"defaultPauseSeconds": 3.0, "hintPenaltyPoints": 0.5}'::jsonb,
  segments jsonb not null default '[]'::jsonb,
  is_public boolean not null default true,
  created_at timestamptz not null default now()
);

-- 4. Recitation Attempts / Scores
create table if not exists public.attempts (
  id uuid primary key default gen_random_uuid(),
  student_id uuid references public.students(id) on delete cascade,
  pack_id text not null,
  score integer not null,
  correct_words integer not null default 0,
  hinted_words integer not null default 0,
  missed_words integer not null default 0,
  duration_seconds integer not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists idx_attempts_student_pack on public.attempts (student_id, pack_id, created_at desc);

-- Enable Row Level Security
alter table public.app_config enable row level security;
alter table public.students enable row level security;
alter table public.packs enable row level security;
alter table public.attempts enable row level security;

-- Public read for published packs
drop policy if exists "packs_public_read" on public.packs;
create policy "packs_public_read" on public.packs
  for select using (is_public = true);

-- Allow recording attempts (student_id validated by FK)
drop policy if exists "attempts_insert_all" on public.attempts;
create policy "attempts_insert_all" on public.attempts
  for insert with check (true);

drop policy if exists "attempts_select_all" on public.attempts;
create policy "attempts_select_all" on public.attempts
  for select using (true);

-- Helper: Verify teacher PIN
create or replace function public._verify_teacher_pin(p_pin text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
begin
  select value into v_hash from public.app_config where key = 'teacher_pin_hash';
  if v_hash is null then
    return false;
  end if;
  return crypt(coalesce(p_pin, ''), v_hash) = v_hash;
end;
$$;

-- RPC: Student login (Name + Password, case-insensitive name)
create or replace function public.student_login(p_name text, p_password text)
returns table(id uuid, name text, display_name text)
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  return query
  select s.id, s.name, s.display_name
  from public.students s
  where lower(trim(s.name)) = lower(trim(coalesce(p_name, '')))
    and crypt(coalesce(p_password, ''), s.password_hash) = s.password_hash
  limit 1;
end;
$$;

-- RPC: Teacher login check
create or replace function public.teacher_verify_pin(p_pin text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  return public._verify_teacher_pin(p_pin);
end;
$$;

-- RPC: Teacher update PIN
create or replace function public.teacher_update_pin(p_old_pin text, p_new_pin text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not public._verify_teacher_pin(p_old_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  if length(trim(coalesce(p_new_pin, ''))) < 4 then
    raise exception 'New passcode must be at least 4 characters';
  end if;
  update public.app_config
  set value = crypt(trim(p_new_pin), gen_salt('bf')), updated_at = now()
  where key = 'teacher_pin_hash';
  return true;
end;
$$;

-- RPC: Teacher create/update student
create or replace function public.teacher_create_student(
  p_pin text,
  p_name text,
  p_password text,
  p_display_name text default null
)
returns table(id uuid, name text, display_name text, created_at timestamptz)
language plpgsql
security definer
set search_path = public, extensions
as $$
#variable_conflict use_column
declare
  v_clean_name text := lower(trim(coalesce(p_name, '')));
  v_display text := nullif(trim(coalesce(p_display_name, '')), '');
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  if length(v_clean_name) < 2 then
    raise exception 'Login must be at least 2 characters';
  end if;
  if v_clean_name ~ '\s' then
    raise exception 'Login must be a single word with no spaces';
  end if;
  if length(coalesce(p_password, '')) < 2 then
    raise exception 'Password must be at least 2 characters';
  end if;

  return query
  insert into public.students (name, display_name, password_hash)
  values (v_clean_name, coalesce(v_display, trim(p_name)), crypt(p_password, gen_salt('bf')))
  on conflict (name) do update
    set display_name = excluded.display_name,
        password_hash = excluded.password_hash
  returning public.students.id, public.students.name, public.students.display_name, public.students.created_at;
end;
$$;

-- RPC: Teacher list students (never exposes password_hash)
create or replace function public.teacher_list_students(p_pin text)
returns table(id uuid, name text, display_name text, created_at timestamptz)
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  return query
  select s.id, s.name, s.display_name, s.created_at
  from public.students s
  order by s.created_at desc;
end;
$$;

-- RPC: Teacher delete student
create or replace function public.teacher_delete_student(p_pin text, p_student_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  delete from public.students where id = p_student_id;
  return true;
end;
$$;

-- RPC: Teacher upsert lesson pack
create or replace function public.teacher_upsert_pack(p_pin text, p_pack jsonb)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_id text := coalesce(nullif(trim(p_pack->>'id'), ''), 'pack-' || extract(epoch from now())::bigint::text);
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  insert into public.packs (id, title, author, language, dir, level, settings, segments, is_public)
  values (
    v_id,
    coalesce(p_pack->>'title', 'Untitled'),
    coalesce(p_pack->>'author', ''),
    coalesce(p_pack->>'language', 'fr-FR'),
    coalesce(p_pack->>'dir', 'ltr'),
    coalesce(p_pack->>'level', ''),
    coalesce(p_pack->'settings', '{"defaultPauseSeconds": 3.0, "hintPenaltyPoints": 0.5}'::jsonb),
    coalesce(p_pack->'segments', '[]'::jsonb),
    true
  )
  on conflict (id) do update
    set title = excluded.title,
        author = excluded.author,
        language = excluded.language,
        dir = excluded.dir,
        level = excluded.level,
        settings = excluded.settings,
        segments = excluded.segments,
        is_public = true;
  return v_id;
end;
$$;

-- RPC: Teacher delete pack
create or replace function public.teacher_delete_pack(p_pin text, p_pack_id text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  delete from public.packs where id = p_pack_id;
  return true;
end;
$$;

-- RPC: Teacher list attempts for analytics dashboard
drop function if exists public.teacher_list_attempts(text);
create or replace function public.teacher_list_attempts(p_pin text)
returns table(
  id uuid,
  student_id uuid,
  student_name text,
  student_username text,
  pack_id text,
  score integer,
  correct_words integer,
  hinted_words integer,
  missed_words integer,
  duration_seconds integer,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not public._verify_teacher_pin(p_pin) then
    raise exception 'Invalid teacher passcode';
  end if;
  return query
  select
    a.id,
    a.student_id,
    coalesce(s.display_name, 'Invité') as student_name,
    coalesce(s.name, '') as student_username,
    a.pack_id,
    a.score,
    a.correct_words,
    a.hinted_words,
    a.missed_words,
    coalesce(a.duration_seconds, 0) as duration_seconds,
    a.created_at
  from public.attempts a
  left join public.students s on s.id = a.student_id
  order by a.created_at desc
  limit 500;
end;
$$;
