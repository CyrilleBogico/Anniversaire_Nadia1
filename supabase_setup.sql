create table if not exists public.confirmations (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    name text not null,
    phone text,
    status text not null check (status in ('present', 'maybe', 'absent')),
    guest_count integer not null default 1 check (guest_count between 1 and 20),
    message text,
    invitation_pass text
);

create unique index if not exists confirmations_name_pass_key
    on public.confirmations (lower(name), invitation_pass);

alter table public.confirmations enable row level security;

drop policy if exists "Guests can insert confirmations" on public.confirmations;

create policy "Guests can insert confirmations"
    on public.confirmations for insert
    to anon, authenticated
    with check (char_length(trim(name)) between 2 and 80);

drop policy if exists "Confirmations are readable" on public.confirmations;
drop policy if exists "Only authenticated administrators can read confirmations" on public.confirmations;
create policy "Only authenticated administrators can read confirmations"
    on public.confirmations for select
    to authenticated
    using ((auth.jwt() ->> 'email') = 'cyrillefashion225@gmail.com');

create table if not exists public.contributions (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    name text not null,
    category text not null check (category in ('Femme', 'Homme')),
    amount integer not null check (amount in (2000, 3000, 4000, 5000)),
    operator text not null check (operator in ('MTN', 'ORANGE')),
    status text not null default 'pending' check (status in ('pending', 'validated', 'rejected')),
    proof_path text not null unique,
    constraint contribution_amount_matches_category check (
        (category = 'Femme' and amount in (2000, 3000))
        or (category = 'Homme' and amount in (4000, 5000))
    ),
    constraint contribution_proof_matches_id check (
        proof_path ~ ('^' || id::text || '[.](png|jpg|webp)$')
    )
);

alter table public.contributions
    drop constraint if exists contributions_amount_check,
    drop constraint if exists contribution_amount_matches_category;

alter table public.contributions
    add constraint contributions_amount_check
        check (amount in (2000, 3000, 4000, 5000)),
    add constraint contribution_amount_matches_category
        check (
            (category = 'Femme' and amount in (2000, 3000))
            or (category = 'Homme' and amount in (4000, 5000))
        );

alter table public.contributions enable row level security;

revoke all on public.contributions from anon, authenticated;
grant insert on public.contributions to anon, authenticated;
grant select on public.contributions to authenticated;
grant update (status) on public.contributions to authenticated;

drop policy if exists "Guests can submit contributions" on public.contributions;
create policy "Guests can submit contributions"
    on public.contributions for insert
    to anon, authenticated
    with check (
        char_length(trim(name)) between 2 and 80
        and status = 'pending'
        and (
            (category = 'Femme' and amount = 3000)
            or (category = 'Homme' and amount = 5000)
        )
    );

drop policy if exists "Only administrators can read contributions" on public.contributions;
create policy "Only administrators can read contributions"
    on public.contributions for select
    to authenticated
    using ((auth.jwt() ->> 'email') = 'cyrillefashion225@gmail.com');

drop policy if exists "Only administrators can update contribution status" on public.contributions;
create policy "Only administrators can update contribution status"
    on public.contributions for update
    to authenticated
    using ((auth.jwt() ->> 'email') = 'cyrillefashion225@gmail.com')
    with check (
        (auth.jwt() ->> 'email') = 'cyrillefashion225@gmail.com'
        and status in ('pending', 'validated', 'rejected')
    );

create or replace view public.contribution_public_list
with (security_invoker = false) as
select name, status, created_at
from public.contributions;

grant select on public.contribution_public_list to anon, authenticated;

create or replace view public.contribution_public_summary
with (security_invoker = false) as
select
    coalesce(sum(amount) filter (where status = 'validated'), 0)::bigint as total_validated,
    count(*) filter (where status = 'validated')::bigint as validated_count
from public.contributions;

grant select on public.contribution_public_summary to anon, authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
    'contribution-proofs',
    'contribution-proofs',
    false,
    5242880,
    array['image/png', 'image/jpeg', 'image/webp']
)
on conflict (id) do update
set public = false,
    file_size_limit = 5242880,
    allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp'];

drop policy if exists "Guests can upload contribution proofs" on storage.objects;
create policy "Guests can upload contribution proofs"
    on storage.objects for insert
    to anon, authenticated
    with check (
        bucket_id = 'contribution-proofs'
        and name ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.](png|jpg|webp)$'
    );

drop policy if exists "Only administrators can read contribution proofs" on storage.objects;
create policy "Only administrators can read contribution proofs"
    on storage.objects for select
    to authenticated
    using (
        bucket_id = 'contribution-proofs'
        and (auth.jwt() ->> 'email') = 'cyrillefashion225@gmail.com'
    );

create schema if not exists private;

create or replace function private.contribution_proof_is_unregistered(object_name text)
returns boolean
language sql
security definer
set search_path = ''
as $$
    select not exists (
        select 1
        from public.contributions
        where proof_path = object_name
    );
$$;

grant usage on schema private to anon, authenticated;
revoke all on function private.contribution_proof_is_unregistered(text) from public;
grant execute on function private.contribution_proof_is_unregistered(text) to anon, authenticated;

drop policy if exists "Guests can remove unregistered contribution proofs" on storage.objects;
create policy "Guests can remove unregistered contribution proofs"
    on storage.objects for delete
    to anon, authenticated
    using (
        bucket_id = 'contribution-proofs'
        and name ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.](png|jpg|webp)$'
        and private.contribution_proof_is_unregistered(name)
    );
