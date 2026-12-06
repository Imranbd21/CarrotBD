-- =============================================================================
-- Carrot (Bangladesh hyper-local marketplace)
-- Tables: profiles, items, chat_rooms, messages + Row Level Security
--
-- Where to run:
--   Supabase Dashboard → SQL Editor → New query → paste this whole file → Run
--
-- Run once on an empty project. To start over, uncomment the RESET block,
-- run it, comment it again, then run this file once more.
--
-- Rules this file follows:
--   * Prices are NUMERIC (never float). Currency is BDT.
--   * Phones are stored only as +8801XXXXXXXXX (013–019).
--   * Locations use Division → District → Upazila → Area, plus lat/lng.
--   * Every timestamp is TIMESTAMPTZ (stored in UTC).
--   * Users can change or delete only their own items.
--   * Users can read and write messages only inside their own chat rooms.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- RESET (keep commented unless you intentionally want to delete all app data)
-- -----------------------------------------------------------------------------
-- drop trigger if exists on_auth_user_created on auth.users;
-- drop table if exists public.messages cascade;
-- drop table if exists public.chat_rooms cascade;
-- drop table if exists public.items cascade;
-- drop table if exists public.profiles cascade;
-- drop function if exists public.items_within_radius(double precision, double precision, double precision);
-- drop function if exists public.get_my_phone();
-- drop function if exists public.is_room_participant(uuid);
-- drop function if exists public.touch_chat_room_on_message();
-- drop function if exists public.set_location_from_lat_lng();
-- drop function if exists public.set_updated_at();
-- drop function if exists public.handle_new_user();

-- -----------------------------------------------------------------------------
-- Extensions
-- PostGIS lives in the `extensions` schema on Supabase.
-- If this fails: Database → Extensions → enable "postgis", then run again.
-- -----------------------------------------------------------------------------
create extension if not exists postgis with schema extensions;

-- -----------------------------------------------------------------------------
-- Shared trigger: keep updated_at in UTC
-- -----------------------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- Copies latitude/longitude into a PostGIS geography point.
-- ST_MakePoint takes (longitude, latitude) — that order is required.
create or replace function public.set_location_from_lat_lng()
returns trigger
language plpgsql
set search_path = public, extensions
as $$
begin
  if new.latitude is not null and new.longitude is not null then
    new.location := extensions.ST_SetSRID(
      extensions.ST_MakePoint(new.longitude, new.latitude),
      4326
    )::extensions.geography;
  else
    new.location := null;
  end if;
  return new;
end;
$$;

-- is_room_participant is created after chat_rooms.
-- A SQL function is checked at creation time, so the table has to exist first.

-- -----------------------------------------------------------------------------
-- profiles
-- One row per auth.users id. A trigger below creates it at sign-up.
-- Phone is private: anon/authenticated cannot select that column.
-- The owner reads it through get_my_phone().
-- -----------------------------------------------------------------------------
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text,
  full_name text not null default '',
  avatar_url text,
  bio text,
  phone text,
  preferred_language text not null default 'bn',
  division text,
  district text,
  upazila text,
  area text,
  latitude double precision,
  longitude double precision,
  location extensions.geography(Point, 4326),
  manner_score numeric(4, 1) not null default 36.5,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint profiles_username_format_chk check (
    username is null
    or username ~ '^[a-z0-9_]{3,30}$'
  ),
  constraint profiles_phone_format_chk check (
    phone is null
    or phone ~ '^\+8801[3-9][0-9]{8}$'
  ),
  constraint profiles_language_chk check (
    preferred_language in ('bn', 'en')
  ),
  constraint profiles_lat_chk check (
    latitude is null or (latitude >= -90 and latitude <= 90)
  ),
  constraint profiles_lng_chk check (
    longitude is null or (longitude >= -180 and longitude <= 180)
  ),
  constraint profiles_manner_score_chk check (
    manner_score >= 0 and manner_score <= 99
  ),
  constraint profiles_bio_len_chk check (
    bio is null or char_length(bio) <= 500
  )
);

create unique index profiles_username_unique_idx
  on public.profiles (username)
  where username is not null;

create unique index profiles_phone_unique_idx
  on public.profiles (phone)
  where phone is not null;

create index profiles_location_gix
  on public.profiles using gist (location);

create index profiles_admin_area_idx
  on public.profiles (division, district, upazila);

comment on table public.profiles is
  'Marketplace user profile. id matches auth.users.id.';
comment on column public.profiles.phone is
  'Private. Stored as +8801XXXXXXXXX. Not selectable by anon or authenticated; use get_my_phone().';
comment on column public.profiles.manner_score is
  'Karrot-style manner temperature. 36.5 is the starting score.';

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, full_name, avatar_url)
  values (
    new.id,
    coalesce(
      new.raw_user_meta_data ->> 'full_name',
      new.raw_user_meta_data ->> 'name',
      ''
    ),
    new.raw_user_meta_data ->> 'avatar_url'
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row
  execute function public.handle_new_user();

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
  before update on public.profiles
  for each row
  execute function public.set_updated_at();

drop trigger if exists profiles_set_location on public.profiles;
create trigger profiles_set_location
  before insert or update of latitude, longitude on public.profiles
  for each row
  execute function public.set_location_from_lat_lng();

-- Returns only the signed-in user's phone. Other people cannot call this for someone else.
create or replace function public.get_my_phone()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select phone
  from public.profiles
  where id = auth.uid();
$$;

revoke all on function public.get_my_phone() from public;
grant execute on function public.get_my_phone() to authenticated;

-- Seller card used on item pages. Phone is intentionally absent.
create or replace view public.seller_cards
with (security_invoker = true) as
select
  id,
  username,
  full_name,
  avatar_url,
  division,
  district,
  upazila,
  area,
  manner_score,
  created_at
from public.profiles;

-- -----------------------------------------------------------------------------
-- items
-- A listing belongs to one seller. Price is NUMERIC BDT.
-- -----------------------------------------------------------------------------
create table public.items (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.profiles (id) on delete cascade,
  title text not null,
  description text not null default '',
  price numeric(12, 2) not null,
  category text not null default 'other',
  condition text not null default 'good',
  status text not null default 'available',
  image_urls text[] not null default '{}',
  division text,
  district text,
  upazila text,
  area text,
  latitude double precision,
  longitude double precision,
  location extensions.geography(Point, 4326),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint items_title_len_chk check (
    char_length(trim(title)) between 2 and 120
  ),
  constraint items_description_len_chk check (
    char_length(description) <= 5000
  ),
  constraint items_price_chk check (
    price >= 0 and price <= 9999999999.99
  ),
  constraint items_category_chk check (
    category in (
      'mobile',
      'electronics',
      'vehicles',
      'furniture',
      'home',
      'fashion',
      'baby',
      'books',
      'sports',
      'other'
    )
  ),
  constraint items_condition_chk check (
    condition in ('new', 'like_new', 'good', 'fair')
  ),
  constraint items_status_chk check (
    status in ('available', 'reserved', 'sold', 'hidden')
  ),
  constraint items_image_count_chk check (
    cardinality(image_urls) <= 10
  ),
  constraint items_lat_chk check (
    latitude is null or (latitude >= -90 and latitude <= 90)
  ),
  constraint items_lng_chk check (
    longitude is null or (longitude >= -180 and longitude <= 180)
  )
);

create index items_seller_id_idx on public.items (seller_id);
create index items_status_created_at_idx on public.items (status, created_at desc);
create index items_category_status_idx on public.items (category, status);
create index items_admin_area_idx on public.items (division, district, upazila);
create index items_location_gix on public.items using gist (location);

comment on table public.items is
  'Second-hand listing. price is BDT stored as numeric(12,2).';
comment on column public.items.image_urls is
  'Cloudinary URLs. Optimize with f_auto,q_auto when uploading. Max 10.';
comment on column public.items.status is
  'available and reserved are public. hidden is visible only to the seller. sold stays public.';

drop trigger if exists items_set_updated_at on public.items;
create trigger items_set_updated_at
  before update on public.items
  for each row
  execute function public.set_updated_at();

drop trigger if exists items_set_location on public.items;
create trigger items_set_location
  before insert or update of latitude, longitude on public.items
  for each row
  execute function public.set_location_from_lat_lng();

-- Nearby listings. radius_meters is clamped between 100m and 50km.
-- security invoker: RLS still hides other people's hidden items.
create or replace function public.items_within_radius(
  user_lat double precision,
  user_lng double precision,
  radius_meters double precision default 5000
)
returns setof public.items
language sql
stable
security invoker
set search_path = public, extensions
as $$
  select item.*
  from public.items as item
  where item.status in ('available', 'reserved')
    and item.location is not null
    and user_lat between -90 and 90
    and user_lng between -180 and 180
    and extensions.ST_DWithin(
      item.location,
      extensions.ST_SetSRID(
        extensions.ST_MakePoint(user_lng, user_lat),
        4326
      )::extensions.geography,
      least(greatest(radius_meters, 100), 50000)
    )
  order by item.created_at desc;
$$;

revoke all on function public.items_within_radius(double precision, double precision, double precision) from public;
grant execute on function public.items_within_radius(double precision, double precision, double precision) to anon, authenticated;

-- -----------------------------------------------------------------------------
-- chat_rooms
-- One room per item + buyer. The seller is copied from the item.
-- -----------------------------------------------------------------------------
create table public.chat_rooms (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.items (id) on delete cascade,
  buyer_id uuid not null references public.profiles (id) on delete cascade,
  seller_id uuid not null references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_message_at timestamptz,
  constraint chat_rooms_distinct_participants_chk check (buyer_id <> seller_id),
  constraint chat_rooms_item_buyer_unique unique (item_id, buyer_id)
);

create index chat_rooms_buyer_id_idx on public.chat_rooms (buyer_id, last_message_at desc);
create index chat_rooms_seller_id_idx on public.chat_rooms (seller_id, last_message_at desc);
create index chat_rooms_item_id_idx on public.chat_rooms (item_id);

comment on table public.chat_rooms is
  'A buyer and the item seller. Only those two users can read the room.';

-- True when the signed-in user is the buyer or the seller of this room.
-- security definer avoids recursive RLS between chat_rooms and messages.
create or replace function public.is_room_participant(target_room_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.chat_rooms as room
    where room.id = target_room_id
      and auth.uid() in (room.buyer_id, room.seller_id)
  );
$$;

revoke all on function public.is_room_participant(uuid) from public;
grant execute on function public.is_room_participant(uuid) to authenticated;

drop trigger if exists chat_rooms_set_updated_at on public.chat_rooms;
create trigger chat_rooms_set_updated_at
  before update on public.chat_rooms
  for each row
  execute function public.set_updated_at();

-- -----------------------------------------------------------------------------
-- messages
-- Realtime is enabled at the bottom of this file.
-- -----------------------------------------------------------------------------
create table public.messages (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.chat_rooms (id) on delete cascade,
  sender_id uuid not null references public.profiles (id) on delete cascade,
  body text not null default '',
  image_url text,
  read_at timestamptz,
  created_at timestamptz not null default now(),
  constraint messages_body_or_image_chk check (
    char_length(trim(body)) > 0
    or image_url is not null
  ),
  constraint messages_body_len_chk check (
    char_length(body) <= 2000
  )
);

create index messages_room_created_at_idx
  on public.messages (room_id, created_at);

comment on table public.messages is
  'Chat message. Select/insert only if is_room_participant(room_id) is true.';

-- Bump the parent room when a message is sent.
-- security definer so the sender does not need an UPDATE policy on chat_rooms.
create or replace function public.touch_chat_room_on_message()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.chat_rooms
  set
    last_message_at = new.created_at,
    updated_at = now()
  where id = new.room_id;
  return new;
end;
$$;

drop trigger if exists messages_touch_chat_room on public.messages;
create trigger messages_touch_chat_room
  after insert on public.messages
  for each row
  execute function public.touch_chat_room_on_message();

-- =============================================================================
-- Grants
-- RLS still decides which rows are visible. Grants only allow the operation.
-- Phone column is revoked so PostgREST cannot return other people's numbers.
-- Message UPDATE is limited to read_at so the body cannot be edited.
-- =============================================================================
revoke all on table public.profiles from anon, authenticated;
grant select (id, username, full_name, avatar_url, bio, preferred_language, division, district, upazila, area, latitude, longitude, manner_score, created_at, updated_at)
  on table public.profiles to anon, authenticated;
grant update (username, full_name, avatar_url, bio, phone, preferred_language, division, district, upazila, area, latitude, longitude)
  on table public.profiles to authenticated;

revoke all on table public.items from anon, authenticated;
grant select on table public.items to anon, authenticated;
grant insert, update, delete on table public.items to authenticated;

revoke all on table public.chat_rooms from anon, authenticated;
grant select, insert on table public.chat_rooms to authenticated;

revoke all on table public.messages from anon, authenticated;
grant select, insert, delete on table public.messages to authenticated;
grant update (read_at) on table public.messages to authenticated;

grant select on public.seller_cards to anon, authenticated;

-- =============================================================================
-- Row Level Security
-- =============================================================================
alter table public.profiles enable row level security;
alter table public.items enable row level security;
alter table public.chat_rooms enable row level security;
alter table public.messages enable row level security;

-- profiles: anyone can read a profile row (phone column is not granted).
-- The signed-in user can update only their own row, and cannot change id.
drop policy if exists profiles_select_public on public.profiles;
create policy profiles_select_public
  on public.profiles
  for select
  to anon, authenticated
  using (true);

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own
  on public.profiles
  for update
  to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

-- No INSERT/DELETE policies. Rows are created by handle_new_user and removed
-- when the auth user is deleted (ON DELETE CASCADE).

-- items: visitors see available, reserved, and sold.
-- The seller also sees their hidden listings.
-- Insert/update/delete only when seller_id is the signed-in user.
-- with check blocks transferring a listing to someone else.
drop policy if exists items_select_visible on public.items;
create policy items_select_visible
  on public.items
  for select
  to anon, authenticated
  using (
    status in ('available', 'reserved', 'sold')
    or seller_id = auth.uid()
  );

drop policy if exists items_insert_own on public.items;
create policy items_insert_own
  on public.items
  for insert
  to authenticated
  with check (seller_id = auth.uid());

drop policy if exists items_update_own on public.items;
create policy items_update_own
  on public.items
  for update
  to authenticated
  using (seller_id = auth.uid())
  with check (seller_id = auth.uid());

drop policy if exists items_delete_own on public.items;
create policy items_delete_own
  on public.items
  for delete
  to authenticated
  using (seller_id = auth.uid());

-- chat_rooms: only the buyer and the seller can see the room.
-- Only the buyer may open a room, and only for an available item they do not own.
-- seller_id must match that item's seller (cannot point the room at a stranger).
drop policy if exists chat_rooms_select_participants on public.chat_rooms;
create policy chat_rooms_select_participants
  on public.chat_rooms
  for select
  to authenticated
  using (auth.uid() in (buyer_id, seller_id));

drop policy if exists chat_rooms_insert_buyer on public.chat_rooms;
create policy chat_rooms_insert_buyer
  on public.chat_rooms
  for insert
  to authenticated
  with check (
    buyer_id = auth.uid()
    and buyer_id <> seller_id
    and exists (
      select 1
      from public.items as item
      where item.id = item_id
        and item.seller_id = seller_id
        and item.status = 'available'
        and item.seller_id <> auth.uid()
    )
  );

-- No UPDATE/DELETE policies for clients.
-- last_message_at is maintained by touch_chat_room_on_message.

-- messages: read and send only inside a room you belong to.
-- sender_id must be you, so nobody can forge a message from the other person.
-- The recipient may set read_at (the only column they are granted UPDATE on).
-- The sender may delete their own message.
drop policy if exists messages_select_participants on public.messages;
create policy messages_select_participants
  on public.messages
  for select
  to authenticated
  using (public.is_room_participant(room_id));

drop policy if exists messages_insert_participants on public.messages;
create policy messages_insert_participants
  on public.messages
  for insert
  to authenticated
  with check (
    sender_id = auth.uid()
    and public.is_room_participant(room_id)
  );

drop policy if exists messages_update_read_at on public.messages;
create policy messages_update_read_at
  on public.messages
  for update
  to authenticated
  using (
    sender_id <> auth.uid()
    and public.is_room_participant(room_id)
  )
  with check (
    sender_id <> auth.uid()
    and public.is_room_participant(room_id)
  );

drop policy if exists messages_delete_own on public.messages;
create policy messages_delete_own
  on public.messages
  for delete
  to authenticated
  using (
    sender_id = auth.uid()
    and public.is_room_participant(room_id)
  );

-- -----------------------------------------------------------------------------
-- Realtime
-- Safe to re-run: duplicate add raises a notice we ignore via the DO block.
-- In Dashboard you can also enable Replication for messages and chat_rooms.
-- -----------------------------------------------------------------------------
do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'messages'
  ) then
    alter publication supabase_realtime add table public.messages;
  end if;

  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'chat_rooms'
  ) then
    alter publication supabase_realtime add table public.chat_rooms;
  end if;
end;
$$;
