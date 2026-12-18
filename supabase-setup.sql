-- KHAZNA vault table + updated_at trigger — run in Supabase SQL Editor
-- (idempotent: safe to re-run; phase 4 step 1.5 added the trigger)
-- Project: jboqlmrbgcxdexrwkbii (same free project as MIZAN)
-- data holds ONLY the client-side encrypted envelope (JSON text).
-- The master password never leaves the user's device.

create table if not exists public.khazna_vault (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  data       text not null,
  updated_at timestamptz not null default now()
);

alter table public.khazna_vault enable row level security;

drop policy if exists khazna_vault_select_own on public.khazna_vault;
drop policy if exists khazna_vault_insert_own on public.khazna_vault;
drop policy if exists khazna_vault_update_own on public.khazna_vault;
drop policy if exists khazna_vault_delete_own on public.khazna_vault;

create policy khazna_vault_select_own on public.khazna_vault
  for select to authenticated using (auth.uid() = user_id);
create policy khazna_vault_insert_own on public.khazna_vault
  for insert to authenticated with check (auth.uid() = user_id);
create policy khazna_vault_update_own on public.khazna_vault
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy khazna_vault_delete_own on public.khazna_vault
  for delete to authenticated using (auth.uid() = user_id);

grant select, insert, update, delete on public.khazna_vault to authenticated;

-- Phase 4 step 1.5: server owns updated_at. Clients never send it;
-- conditional PATCH (user_id + literal updated_at) detects a write
-- from another device as zero rows. search_path='' hardens the
-- function; now() is pg_catalog and resolves regardless.
create or replace function public.khazna_touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists khazna_vault_touch on public.khazna_vault;
create trigger khazna_vault_touch
  before update on public.khazna_vault
  for each row execute function public.khazna_touch_updated_at();

-- Verify: updated_at must be timestamptz, trigger must exist.
-- Expected: one row, data_type = 'timestamp with time zone'.
select column_name, data_type
from information_schema.columns
where table_schema = 'public' and table_name = 'khazna_vault'
  and column_name = 'updated_at';

select trigger_name, event_manipulation, action_timing
from information_schema.triggers
where event_object_schema = 'public'
  and event_object_table = 'khazna_vault';

-- Rollback (only if needed; clients then fall back to client-sent
-- updated_at being ignored, so run rollback together with reverting
-- the app release):
--   drop trigger if exists khazna_vault_touch on public.khazna_vault;
--   drop function if exists public.khazna_touch_updated_at();
