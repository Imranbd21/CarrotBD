-- =============================================================================
-- Follow-up to 001_profiles_items_chat.sql
--
-- Where to run:
--   Supabase Dashboard → SQL Editor → New query → paste this whole file → Run
--
-- Safe to run once after 001. It does not delete data.
--
-- What it changes:
--   * Clients cannot set created_at, location, last_message_at, or read_at.
--   * Profile latitude/longitude are private. The owner uses get_my_location().
--   * messages.sender_id is indexed so user deletion does not scan every message.
--   * The district feed and unread messages get matching indexes.
--   * RLS policies cache auth.uid() once per query.
--   * Nearby search returns at most 100 rows.
-- =============================================================================

-- Clients may write listing content only. Triggers still set timestamps and location.
revoke insert, update on table public.items from authenticated;
grant insert (
  seller_id, title, description, price, category, condition, status,
  image_urls, division, district, upazila, area, latitude, longitude
) on table public.items to authenticated;
grant update (
  title, description, price, category, condition, status,
  image_urls, division, district, upazila, area, latitude, longitude
) on table public.items to authenticated;

revoke insert on table public.chat_rooms from authenticated;
grant insert (item_id, buyer_id, seller_id)
  on table public.chat_rooms to authenticated;

revoke insert on table public.messages from authenticated;
grant insert (room_id, sender_id, body, image_url)
  on table public.messages to authenticated;

-- Hide exact profile coordinates. Area text stays public.
revoke select (latitude, longitude) on table public.profiles from anon, authenticated;

create or replace function public.get_my_location()
returns table (latitude double precision, longitude double precision)
language sql
stable
security definer
set search_path = public
as $$
  select p.latitude, p.longitude
  from public.profiles as p
  where p.id = (select auth.uid());
$$;

revoke all on function public.get_my_location() from public;
grant execute on function public.get_my_location() to authenticated;

create index if not exists messages_sender_id_idx
  on public.messages (sender_id);

create index if not exists items_available_district_created_idx
  on public.items (district, created_at desc)
  where status = 'available';

create index if not exists messages_unread_idx
  on public.messages (room_id, created_at)
  where read_at is null;

-- Cache auth.uid() once per statement inside the helper functions.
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
      and (select auth.uid()) in (room.buyer_id, room.seller_id)
  );
$$;

create or replace function public.get_my_phone()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select phone
  from public.profiles
  where id = (select auth.uid());
$$;

-- Nearby listings stay security invoker so RLS still hides hidden items.
-- The row cap keeps a wide radius from returning the whole table.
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
  order by item.created_at desc
  limit 100;
$$;

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own
  on public.profiles
  for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

drop policy if exists items_select_visible on public.items;
create policy items_select_visible
  on public.items
  for select
  to anon, authenticated
  using (
    status in ('available', 'reserved', 'sold')
    or seller_id = (select auth.uid())
  );

drop policy if exists items_insert_own on public.items;
create policy items_insert_own
  on public.items
  for insert
  to authenticated
  with check (seller_id = (select auth.uid()));

drop policy if exists items_update_own on public.items;
create policy items_update_own
  on public.items
  for update
  to authenticated
  using (seller_id = (select auth.uid()))
  with check (seller_id = (select auth.uid()));

drop policy if exists items_delete_own on public.items;
create policy items_delete_own
  on public.items
  for delete
  to authenticated
  using (seller_id = (select auth.uid()));

drop policy if exists chat_rooms_select_participants on public.chat_rooms;
create policy chat_rooms_select_participants
  on public.chat_rooms
  for select
  to authenticated
  using ((select auth.uid()) in (buyer_id, seller_id));

drop policy if exists chat_rooms_insert_buyer on public.chat_rooms;
create policy chat_rooms_insert_buyer
  on public.chat_rooms
  for insert
  to authenticated
  with check (
    buyer_id = (select auth.uid())
    and buyer_id <> seller_id
    and exists (
      select 1
      from public.items as item
      where item.id = item_id
        and item.seller_id = seller_id
        and item.status = 'available'
        and item.seller_id <> (select auth.uid())
    )
  );

drop policy if exists messages_select_participants on public.messages;
create policy messages_select_participants
  on public.messages
  for select
  to authenticated
  using ((select public.is_room_participant(room_id)));

drop policy if exists messages_insert_participants on public.messages;
create policy messages_insert_participants
  on public.messages
  for insert
  to authenticated
  with check (
    sender_id = (select auth.uid())
    and (select public.is_room_participant(room_id))
  );

drop policy if exists messages_update_read_at on public.messages;
create policy messages_update_read_at
  on public.messages
  for update
  to authenticated
  using (
    sender_id <> (select auth.uid())
    and (select public.is_room_participant(room_id))
  )
  with check (
    sender_id <> (select auth.uid())
    and (select public.is_room_participant(room_id))
  );

drop policy if exists messages_delete_own on public.messages;
create policy messages_delete_own
  on public.messages
  for delete
  to authenticated
  using (
    sender_id = (select auth.uid())
    and (select public.is_room_participant(room_id))
  );
