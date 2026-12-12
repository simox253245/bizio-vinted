-- Vinted Studio AI: schema iniziale per le licenze.
-- Esegui questo file nel SQL Editor del progetto Supabase.
create extension if not exists pgcrypto;

create table if not exists public.licenses (
  id uuid primary key default gen_random_uuid(),
  key_hash text not null unique,
  plan text not null check (plan in ('monthly', 'annual', 'lifetime')),
  status text not null default 'active' check (status in ('active', 'revoked')),
  customer_email text,
  source_invoice_id text unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  activated_at timestamptz,
  notes text,
  constraint licenses_expiry_valid check (
    (plan = 'lifetime' and expires_at is null)
    or (plan in ('monthly', 'annual') and expires_at is not null)
  )
);

create index if not exists licenses_status_idx on public.licenses(status);
create index if not exists licenses_expires_at_idx on public.licenses(expires_at);

alter table public.licenses enable row level security;

-- Nessuna policy pubblica: solo il backend, usando la chiave segreta
-- conservata in Vercel, potrà leggere o modificare le licenze.
