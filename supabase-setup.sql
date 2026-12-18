-- KHAZNA vault table — run once in Supabase SQL Editor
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
