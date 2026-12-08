-- =====================================================================
-- נוכחות בחוגים – הקמת מסד הנתונים ב-Supabase
-- מריצים פעם אחת: Supabase ← SQL Editor ← New query ← מדביקים הכול ← Run
-- =====================================================================

-- ---------- טבלאות ----------
create table if not exists public.courses (
  id       text primary key,
  name     text not null,
  day      smallint check (day between 0 and 6),   -- 0 = ראשון ... 6 = שבת
  time     text,                                   -- למשל 17:00
  ticket   boolean not null default false,         -- חוג שמשלמים בו בכניסה ומוסרים כרטיס
  created  date default current_date
);

create table if not exists public.members (
  id         text primary key,
  course_id  text not null references public.courses(id) on delete cascade,
  name       text not null,
  phone      text default '',
  since      date,                                 -- מתי הצטרף/ה לחוג
  archived   boolean not null default false,       -- הוסר/ה מהרשימה (ההיסטוריה נשמרת)
  created    date default current_date
);

create table if not exists public.sessions (
  id          text primary key,                    -- חוג_תאריך_שעה
  course_id   text not null references public.courses(id) on delete cascade,
  date        date not null,
  time        text not null,
  att         jsonb not null default '{}'::jsonb,  -- מי נכח/ה: { "<member id>": 1 }
  tix         jsonb not null default '{}'::jsonb,  -- מי מסר/ה כרטיס: { "<member id>": 1 }
  updated     timestamptz default now(),
  updated_by  text                                 -- אימייל של מי שעדכן אחרון
);

-- הצוות: מי מורשה להשתמש באפליקציה ובאיזה תפקיד (מנוהל מתוך האפליקציה, בלשונית "צוות")
create table if not exists public.staff (
  email    text primary key,
  name     text default '',
  role     text not null default 'teacher' check (role in ('teacher','admin')),
  created  timestamptz default now()
);

-- מעבר מהגרסה הקודמת: מי שהיה בטבלת admins עובר לצוות כאדמין
do $$
begin
  if to_regclass('public.admins') is not null then
    insert into public.staff (email, role)
      select lower(email), 'admin' from public.admins
      on conflict (email) do update set role = 'admin';
    drop table public.admins;
  end if;
end $$;

create index if not exists members_course_idx  on public.members(course_id);
create index if not exists sessions_course_idx on public.sessions(course_id, date);

-- ---------- התפקיד של המשתמש המחובר ----------
create or replace function public.my_role()
returns text
language sql stable security definer set search_path = public
as $$
  select role from public.staff
  where lower(email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  limit 1;
$$;

create or replace function public.is_staff()
returns boolean
language sql stable security definer set search_path = public
as $$ select public.my_role() is not null; $$;

create or replace function public.is_admin()
returns boolean
language sql stable security definer set search_path = public
as $$ select coalesce(public.my_role() = 'admin', false); $$;

-- מצב ההרשמה של אנשי הצוות (לאדמין בלבד)
create or replace function public.staff_status()
returns table (email text, registered boolean, confirmed boolean, last_sign_in timestamptz)
language plpgsql stable security definer set search_path = public, auth
as $$
begin
  if not public.is_admin() then return; end if;
  return query
    select s.email, u.id is not null, u.email_confirmed_at is not null, u.last_sign_in_at
    from public.staff s
    left join auth.users u on lower(u.email) = lower(s.email);
end $$;

revoke execute on function public.my_role()      from public, anon;
revoke execute on function public.is_staff()     from public, anon;
revoke execute on function public.is_admin()     from public, anon;
revoke execute on function public.staff_status() from public, anon;
grant  execute on function public.my_role()      to authenticated;
grant  execute on function public.is_staff()     to authenticated;
grant  execute on function public.is_admin()     to authenticated;
grant  execute on function public.staff_status() to authenticated;

-- תמיד חייב להישאר לפחות אדמין אחד
create or replace function public.keep_one_admin()
returns trigger
language plpgsql
as $$
begin
  if old.role = 'admin' and (tg_op = 'DELETE' or new.role <> 'admin') then
    if not exists (select 1 from public.staff where role = 'admin' and email <> old.email) then
      raise exception 'חייב להישאר לפחות אדמין אחד';
    end if;
  end if;
  return coalesce(new, old);
end $$;
drop trigger if exists keep_one_admin on public.staff;
create trigger keep_one_admin before update or delete on public.staff
  for each row execute function public.keep_one_admin();

-- ---------- הרשאות (Row Level Security) ----------
-- רק אנשי צוות (מטבלת staff) רואים ועורכים. מחיקת חוגים ומשתתפים וניהול הצוות – רק אדמין.
alter table public.courses  enable row level security;
alter table public.members  enable row level security;
alter table public.sessions enable row level security;
alter table public.staff    enable row level security;

-- courses
drop policy if exists "courses read"   on public.courses;
drop policy if exists "courses insert" on public.courses;
drop policy if exists "courses update" on public.courses;
drop policy if exists "courses delete" on public.courses;
create policy "courses read"   on public.courses for select to authenticated using ((select public.is_staff()));
create policy "courses insert" on public.courses for insert to authenticated with check ((select public.is_staff()));
create policy "courses update" on public.courses for update to authenticated using ((select public.is_staff())) with check ((select public.is_staff()));
create policy "courses delete" on public.courses for delete to authenticated using ((select public.is_admin()));

-- members
drop policy if exists "members read"   on public.members;
drop policy if exists "members insert" on public.members;
drop policy if exists "members update" on public.members;
drop policy if exists "members delete" on public.members;
create policy "members read"   on public.members for select to authenticated using ((select public.is_staff()));
create policy "members insert" on public.members for insert to authenticated with check ((select public.is_staff()));
create policy "members update" on public.members for update to authenticated using ((select public.is_staff())) with check ((select public.is_staff()));
create policy "members delete" on public.members for delete to authenticated using ((select public.is_admin()));

-- sessions (מדריכה יכולה למחוק שיעור ריק – זה קורה אוטומטית כשמבטלים את כל הסימונים)
drop policy if exists "sessions read"   on public.sessions;
drop policy if exists "sessions insert" on public.sessions;
drop policy if exists "sessions update" on public.sessions;
drop policy if exists "sessions delete" on public.sessions;
create policy "sessions read"   on public.sessions for select to authenticated using ((select public.is_staff()));
create policy "sessions insert" on public.sessions for insert to authenticated with check ((select public.is_staff()));
create policy "sessions update" on public.sessions for update to authenticated using ((select public.is_staff())) with check ((select public.is_staff()));
create policy "sessions delete" on public.sessions for delete to authenticated using ((select public.is_staff()));

-- staff: כל אחד רואה את השורה של עצמו; האדמין רואה ומנהל את כולם
drop policy if exists "staff read"   on public.staff;
drop policy if exists "staff insert" on public.staff;
drop policy if exists "staff update" on public.staff;
drop policy if exists "staff delete" on public.staff;
create policy "staff read"   on public.staff for select to authenticated
  using ((select public.is_admin()) or lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));
create policy "staff insert" on public.staff for insert to authenticated with check ((select public.is_admin()));
create policy "staff update" on public.staff for update to authenticated using ((select public.is_admin())) with check ((select public.is_admin()));
create policy "staff delete" on public.staff for delete to authenticated using ((select public.is_admin()));

-- ---------- עדכונים חיים בין מכשירים ----------
do $$
begin
  begin alter publication supabase_realtime add table public.courses;  exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.members;  exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.sessions; exception when duplicate_object then null; end;
end $$;

-- ---------- האדמין הראשון ----------
-- בהתקנה חדשה: החליפו לאימייל של האדמין והריצו פעם אחת. משם ממשיכים מתוך האפליקציה.
-- (מי שהיה בטבלת admins בגרסה הקודמת כבר הועבר אוטומטית.)
-- insert into public.staff (email, role) values ('admin@example.com', 'admin') on conflict (email) do update set role = 'admin';
