// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_file_object, what a manifest says about one file, and its
//! functions, with those of the sources of its data.

use super::*;

/// How a flag of a `T` is read: whether it is set, cleared or not stated.
/// cbindgen:no-export
type FlagGetter<T> = fn(&T) -> Option<bool>;
/// How a flag of a `T` is stated as set or cleared, or taken away.
/// cbindgen:no-export
type FlagSetter<T> = fn(&mut T, Option<bool>);

/// The strings of a file object as C takes them: each ends in a NUL. Rust
/// keeps none of them that way, so a copy of a string is made when a caller
/// first asks for it, and stays until the object is given another one
/// there.
#[derive(Debug, Default)]
pub(super) struct Texts {
    name: OnceBox<CString>,
    user_name: OnceBox<Option<CString>>,
    group_name: OnceBox<Option<CString>>,
    fs_label: OnceBox<Option<CString>>,
    gpt_label: OnceBox<Option<CString>>,
    /// The names of the extended attributes, in their order. An add puts
    /// the name of a new one where it goes among them, and the others stay
    /// where they are.
    xattr_names: OnceBox<Runs<CString>>,
    extensions: ExtensionTexts,
    /// The strings of the sources, each at its number, made for all of
    /// them when a caller first asks for one. They go when the contents
    /// objects are set or the name of the object changes. An add puts
    /// those of the new source after them, and the others stay where they
    /// are, but for the source of the object's own name, which the first
    /// contents object takes the place of. A change of the type changes
    /// none of them, see [`uapi16_file_object::source_texts`].
    sources: OnceBox<Vec<SourceTexts>>,
}

/// The strings of a source as C takes them, see [`Texts`].
#[derive(Debug, Default)]
struct SourceTexts {
    /// The path of its file, of a source of a file. A contents object that
    /// names no place, and the source that a regular file without any has,
    /// have the object's own name, but for the root, whose name is no file.
    file: Option<CString>,
    /// Its URL, of a source at one.
    url: Option<CString>,
    /// The encoding the data is stored in.
    encoding: Option<CString>,
    /// The names and the values of the header fields of a URL, in their
    /// order. A value is overwritten with zeroes when it goes, as the one
    /// of the contents object is.
    http_headers: Box<[(CString, WipedCString)]>,
}

impl From<&Source<'_>> for SourceTexts {
    /// The strings of the source `source`.
    fn from(source: &Source<'_>) -> SourceTexts {
        let text = |text: &str| CString::new(text).unwrap_or_default();
        let (file, url) = match source.location() {
            SourceLocation::File(path) => (Some(text(path.as_str())), None),
            SourceLocation::Url(url) => (None, Some(text(url))),
            SourceLocation::NoFile | SourceLocation::Literal(_) => (None, None),
        };
        SourceTexts {
            file,
            url,
            encoding: source.encoding().map(text),
            http_headers: source.http_headers().map(Texts::header_field).collect(),
        }
    }
}

/// The extension fields of an object as C takes them: their names, made for
/// all of them when a caller first asks for one, in their order, each with
/// its value, which is made when a caller first asks for it. An add puts the
/// name of a new field where it goes among them, makes the value of the
/// field it gives a value anew, and leaves the other strings where they
/// are. They go when the fields are set.
#[derive(Debug, Default)]
pub(super) struct ExtensionTexts(OnceBox<Runs<(CString, OnceBox<CString>)>>);

impl ExtensionTexts {
    /// Forgets the strings, as the fields they are of are gone.
    pub(super) fn reset(&mut self) {
        self.0.reset();
    }

    /// Notes that the field `name` was added or was given a value. Its
    /// value is made anew when a caller asks for it, and the strings of the
    /// other fields stay where they are. A name has no NUL, so the strings
    /// are in the order of the names.
    pub(super) fn added(&mut self, name: &ExtensionName) {
        let Some(texts) = self.0.get_mut() else {
            return;
        };
        match texts.search(ExtensionTexts::order(name.as_str())) {
            Ok(at) => texts.at_mut(at).1.reset(),
            Err(at) => texts.insert(at, (CString::new(name.as_str()).unwrap_or_default(), OnceBox::new())),
        }
    }

    /// How the strings of a field are ordered against the name `name`.
    fn order(name: &str) -> impl Fn(&(CString, OnceBox<CString>)) -> Ordering + '_ {
        |(listed, _)| listed.to_bytes().cmp(name.as_bytes())
    }

    /// The names of `fields`, the fields of the object, each with the place
    /// of its value.
    fn names(&self, fields: &Extensions) -> &Runs<(CString, OnceBox<CString>)> {
        let listed = || {
            let name = |name: &ExtensionName| CString::new(name.as_str()).unwrap_or_default();
            Runs::new(fields.iter().map(|(field, _)| (name(field), OnceBox::new())))
        };
        self.0.get_or_init(listed)
    }

    /// The value of the field `name` of `fields`, as `value` keeps it. A
    /// value has no NUL: a reader takes none, also not as an escape.
    fn value<'v>(fields: &Extensions, name: &CStr, value: &'v OnceBox<CString>) -> &'v CString {
        value.get_or_init(|| {
            let found = name.to_str().ok().and_then(|name| fields.get(name));
            CString::new(found.map_or("", ExtensionValue::as_str)).unwrap_or_default()
        })
    }

    /// What a getter of extension field number `index` stores, of the fields
    /// `fields` of the object, which has a field of that number.
    pub(super) fn field(&self, fields: &Extensions, index: usize) -> Result<uapi16_extension_t, uapi16_error> {
        let (name, value) = self.names(fields).get(index).ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_extension_t {
            name: name.as_ptr(),
            value: ExtensionTexts::value(fields, name, value).as_ptr(),
        })
    }

    /// What a getter of the value of the extension field `name` stores, of
    /// the fields `fields` of the object: -ENODATA where it has no field of
    /// that name. The value is looked up by its name, and only the names
    /// are made for all fields.
    pub(super) fn value_of(&self, fields: &Extensions, name: &str) -> Result<*const c_char, uapi16_error> {
        if fields.get(name).is_none() {
            return Err(uapi16_error::absent());
        }
        let names = self.names(fields);
        let at = names.search(ExtensionTexts::order(name));
        let (listed, value) = names.at(at.map_err(|_| uapi16_error::absent())?);
        Ok(ExtensionTexts::value(fields, listed, value).as_ptr())
    }
}

impl Texts {
    /// The string `text` as a getter stores it, which `slot` keeps:
    /// -ENODATA where there is none, and for one with a NUL, which C can't
    /// take.
    pub(super) fn stored(slot: &OnceBox<Option<CString>>, text: Option<&str>) -> Result<*const c_char, uapi16_error> {
        let kept = slot.get_or_init(|| text.and_then(|text| CString::new(text).ok()));
        kept.as_deref().map(CStr::as_ptr).ok_or_else(uapi16_error::absent)
    }

    /// The name and the value of a header field as C takes them.
    pub(super) fn header_field((name, value): (&str, &str)) -> (CString, WipedCString) {
        (CString::new(name).unwrap_or_default(), WipedCString::new(value))
    }
}

/// Summary: create file objects and get and set their common fields
///
/// A uapi16_file_object holds what a manifest states about one file, or
/// about the root directory of the tree that the manifest describes.
/// uapi16_file_object_new() creates one, uapi16_reader_next() reads one,
/// uapi16_reader_root() returns the root of a reader, and
/// uapi16_file_object_free() frees a file object.
///
/// The root is the file object with the empty name. It is a directory.
/// Besides its own attributes, the root holds the features that the
/// manifest records, the order of its file objects and which files of its
/// tree it lists, see uapi16_file_object_set_features(3), the label, UUID
/// and volume serial number of the file system, see
/// uapi16_file_object_set_fs_label(3), and the disk UUID of a GPT partition
/// table. It has no size, no hash, no target, no device numbers, no inode
/// token, no DOS attributes and no partition fields.
///
/// A setter stores what it is given, and checks only its arguments. A
/// writer checks the whole object when it writes it. A reader also fills in
/// the values that the manifest implies without stating them: a size and a
/// hash that follow from other fields, and the defaults of the features
/// that the manifest records, such as a cleared flag or an empty list of
/// extended attributes. Getters return them like any other value, and a
/// writer leaves them out again. A filled-in value that the caller passes
/// back to a setter becomes a stated value.
///
/// A reader refuses a manifest, and a writer an object, with a field that
/// holds one of the `_NONE` values, such as UAPI16_SIZE_NONE.
///
/// The object keeps a copy of every string and all bytes that it is given,
/// and takes ownership of the contents objects that it is given.
///
/// Return value: On failure, the functions that take `reterr_error` also
/// store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
/// kind is the one given in parentheses after the errno below. The caller
/// frees it with uapi16_error_free().
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `object` is NULL, or one of the
///   `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
#[derive(Debug)]
pub(super) struct uapi16_file_object {
    /// What the object says of the file. The root is here as well, under
    /// the empty name and as a directory: a setter stores what it is given,
    /// and a writer refuses a root that has what only another file object
    /// has.
    pub(super) file: FileObject,
    /// What only the root says: the identity of its file system. A writer
    /// refuses any other object that has one.
    pub(super) file_system: FileSystemIdentity,
    /// `gptDiskUuid`, which only the root says. A writer refuses any other
    /// object that has it, and a manifest writer the root as well.
    pub(super) gpt_disk_uuid: Option<Uuid>,
    /// `features` and `order`, which only the root says. A root that lists
    /// no features records the default ones, and any other object none, so
    /// neither lists exactly those. A writer refuses any other object that
    /// has either.
    pub(super) features: Option<Features>,
    order: Option<Order>,
    /// `complete`, which only the root says. An object without the field
    /// says `yes`, and a writer refuses any other object that says more.
    complete: Complete,
    texts: Texts,
    /// The contents objects as uapi16_file_object_contents_object() lends
    /// them, one place for each, made for all of them when a caller first
    /// asks for one. Each is made in its place when a caller first asks for
    /// it, as the contents object of its number, and stays where it is. They
    /// go with every change of the contents objects, see
    /// [`uapi16_file_object::contents_changed`].
    lent: OnceBox<Box<[OnceBox<uapi16_contents_object>]>>,
    pub(super) process: Process,
}

impl Object for uapi16_file_object {}

impl From<FileObject> for uapi16_file_object {
    /// The object of this process for the file object `object`, which says
    /// nothing of what only the root says.
    fn from(object: FileObject) -> uapi16_file_object {
        uapi16_file_object {
            file: object,
            file_system: FileSystemIdentity::default(),
            gpt_disk_uuid: None,
            features: None,
            order: None,
            complete: Complete::Yes,
            texts: Texts::default(),
            lent: OnceBox::new(),
            process: Process::current(),
        }
    }
}

impl From<&RootObject> for uapi16_file_object {
    /// The object of this process for the root file object `root`, such as
    /// one that a reader read, with all it says. A root that records the
    /// default features lists none, as a writer writes it.
    fn from(root: &RootObject) -> uapi16_file_object {
        let mut object = FileObject::new(Name::ROOT.to_owned());
        object.set_inode_type(InodeType::Directory);
        *object.inode_mut() = root.inode().clone();
        object.set_validity_window(root.validity_window());
        object.set_extensions(
            root.extensions()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        );
        let features = root.features();
        uapi16_file_object {
            file_system: root.file_system().clone(),
            gpt_disk_uuid: root.gpt_disk_uuid(),
            features: (features != Features::DEFAULT).then_some(features),
            order: root.order(),
            complete: root.complete(),
            ..uapi16_file_object::from(object)
        }
    }
}

impl uapi16_file_object {
    /// The Linux inode flags a manifest has: the bit FS_IOC_GETFLAGS has
    /// for each, how it is read and how it is set.
    pub(super) const INODE_FLAGS: [(IFlags, FlagGetter<InodeAttributes>, FlagSetter<InodeAttributes>); 5] = [
        (
            IFlags::APPEND,
            InodeAttributes::flag_append_only,
            InodeAttributes::set_flag_append_only,
        ),
        (
            IFlags::IMMUTABLE,
            InodeAttributes::flag_immutable,
            InodeAttributes::set_flag_immutable,
        ),
        (
            IFlags::NOATIME,
            InodeAttributes::flag_no_atime,
            InodeAttributes::set_flag_no_atime,
        ),
        (
            IFlags::NOCOW,
            InodeAttributes::flag_no_cow,
            InodeAttributes::set_flag_no_cow,
        ),
        (
            IFlags::NODUMP,
            InodeAttributes::flag_no_dump,
            InodeAttributes::set_flag_no_dump,
        ),
    ];
    /// The DOS attributes a manifest has a field for: the bit a directory
    /// entry of FAT has for each, how it is read and how it is set.
    pub(super) const DOS_ATTRIBUTES: [(u32, FlagGetter<FileObject>, FlagSetter<FileObject>); 3] = [
        (
            DosAttributes::HIDDEN,
            FileObject::flag_hidden,
            FileObject::set_flag_hidden,
        ),
        (
            DosAttributes::SYSTEM,
            FileObject::flag_system,
            FileObject::set_flag_system,
        ),
        (
            DosAttributes::ARCHIVE,
            FileObject::flag_archive,
            FileObject::set_flag_archive,
        ),
    ];
    /// The flags of a partition that have a field of their own: the bit
    /// gptFlags has for each, how it is read and how it is set.
    const GPT_FLAGS: [(uapi16_gpt_flag_t, FlagGetter<GptPartition>, FlagSetter<GptPartition>); 2] = [
        (
            uapi16_gpt_flag_t::UAPI16_GPT_FLAG_NO_AUTO,
            GptPartition::flag_no_auto,
            GptPartition::set_flag_no_auto,
        ),
        (
            uapi16_gpt_flag_t::UAPI16_GPT_FLAG_GROW_FILE_SYSTEM,
            GptPartition::flag_grow_file_system,
            GptPartition::set_flag_grow_file_system,
        ),
    ];

    /// What uapi16_file_object_new() does with the copy of the name it is
    /// given. A new root is that of a new root file object, which declares
    /// the code point order.
    pub(super) fn new(name: NameBuf) -> uapi16_file_object {
        if name.is_root() {
            return uapi16_file_object::from(&RootObject::default());
        }
        uapi16_file_object::from(FileObject::new(name))
    }

    /// Whether the object is the root: the one with the empty name.
    pub(super) fn is_root(&self) -> bool {
        self.file.name().is_root()
    }

    /// The root file object of what the object says, whatever its name is.
    /// Its order is that of the object, also where that is none, and not
    /// the one a new root file object declares.
    pub(super) fn unchecked_root(&self) -> RootObject {
        let mut root = RootObject::default();
        *root.inode_mut() = self.file.inode().clone();
        *root.file_system_mut() = self.file_system.clone();
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.set_features(self.features.unwrap_or(Features::DEFAULT));
        root.set_order(self.order);
        root.set_complete(self.complete);
        root.set_validity_window(self.file.validity_window());
        root.set_extensions(
            self.file
                .extensions()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        );
        root
    }

    /// The error of a writer that is given an object with the field
    /// `field`, which a manifest can't hold on it, as the record with the
    /// number `record_number`, or as one that is in no record yet for None. It
    /// says what a reader says of such a record, which `rule` ends, and names
    /// the record and the object as the errors of a writer of Rust do.
    fn not_permitted(&self, field: Field, record_number: Option<u64>, rule: &str) -> uapi16_error {
        let subject = if self.is_root() {
            Subject::root(record_number)
        } else {
            Subject::new(&self.file, record_number)
        };
        let message = subject.says(format_args!("'{}' {}", field, rule));
        let error = Error::manifest(ManifestProblem::FieldNotPermitted, message)
            .at(field)
            .named(self.file.name().as_str())
            .in_record(record_number);
        uapi16_error::from(error)
    }

    /// The object as the root file object a writer takes. The root has no
    /// size, no hash, no contents, no token, no device numbers, no fields of
    /// a partition and no DOS attributes, so an object that states one of
    /// them is refused, for the first of them that a reader refuses a root
    /// with such fields for. An object with another name is no root. The
    /// error names the root as a reader does, as the record with the number
    /// `record_number`, that of the root for a writer of records, or as one
    /// that is in no record yet for None.
    pub(super) fn to_root(&self, record_number: Option<u64>) -> Result<RootObject, uapi16_error> {
        if !self.is_root() {
            return Err(uapi16_error::misuse());
        }
        match self.file.file_only_field(Vacant::NONE) {
            Some(field) => Err(self.not_permitted(field, record_number, "is not permitted on the root file object")),
            None => Ok(self.unchecked_root()),
        }
    }

    /// The object as a file object a writer takes, as the record with the
    /// number `record_number`, or as one in no record yet for None. Only the
    /// root has features, an order, which files the manifest lists and the
    /// identity of a file system, so any other object that has one of them
    /// or a part of one is refused, as a reader refuses it. The root is
    /// passed on as it is: the writer says what it makes of a file object
    /// without a name.
    pub(super) fn as_file(&self, record_number: Option<u64>) -> Result<&FileObject, uapi16_error> {
        match self.root_only_field() {
            Some(field) if !self.is_root() => {
                Err(self.not_permitted(field, record_number, "is only permitted on the root file object"))
            }
            _ => Ok(&self.file),
        }
    }

    /// The first field the object has of those only the root has, which
    /// are kept next to its file object. None for an object without any.
    pub(super) fn root_only_field(&self) -> Option<Field> {
        let root_only_fields = [
            (Field::Complete, self.complete != Complete::Yes),
            (Field::FatSerial, self.file_system.fat_serial().is_some()),
            (Field::Features, self.features.is_some()),
            (Field::FsLabel, self.file_system.label().is_some()),
            (Field::FsUuid, self.file_system.uuid().is_some()),
            (Field::GptDiskUuid, self.gpt_disk_uuid.is_some()),
            (Field::Order, self.order.is_some()),
        ];
        let mut fields = root_only_fields.into_iter();
        fields.find(|(_, has)| *has).map(|(field, _)| field)
    }

    /// What uapi16_file_object_set_name() does with the copy of the name it
    /// is given.
    pub(super) fn set_name(&mut self, name: NameBuf) -> Result<(), uapi16_error> {
        if self.is_root() || name.is_root() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.file.set_name(name);
        self.texts.name.reset();
        self.texts.sources.reset();
        Ok(())
    }

    /// What uapi16_file_object_name() stores.
    pub(super) fn name(&self) -> Result<*const c_char, uapi16_error> {
        let object = self.file()?;
        let name = || CString::new(object.name().as_str()).unwrap_or_default();
        Ok(self.texts.name.get_or_init(name).as_ptr())
    }

    /// What uapi16_file_object_set_type() does.
    pub(super) fn set_type(&mut self, st_mode: u32) -> Result<(), uapi16_error> {
        let inode_type = InodeType::from_st_mode(st_mode).map_err(|_| uapi16_error::misuse())?;
        if self.is_root() && inode_type != InodeType::Directory {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.file.set_inode_type(inode_type);
        // A type with data fills in what follows from the contents objects,
        // also in them, where it was not filled in before.
        self.lent.reset();
        Ok(())
    }

    /// What uapi16_file_object_set_mode() does: UAPI16_MODE_NONE takes the
    /// mode away.
    pub(super) fn set_mode(&mut self, st_mode: u32) -> Result<(), uapi16_error> {
        let mode = match st_mode {
            UAPI16_MODE_NONE => None,
            st_mode => Some(Mode::from_st_mode(st_mode).map_err(|_| uapi16_error::misuse())?),
        };
        self.process.check()?;
        self.file.inode_mut().set_mode(mode);
        Ok(())
    }

    /// The inode attributes, to change them, in the process that made the
    /// object.
    pub(super) fn inode_mut(&mut self) -> Result<&mut InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.file.inode_mut())
    }

    /// The inode attributes, in the process that made the object.
    pub(super) fn inode(&self) -> Result<&InodeAttributes, uapi16_error> {
        self.process.check()?;
        Ok(self.file.inode())
    }

    /// The file object, to change it, in the process that made the object.
    pub(super) fn file_mut(&mut self) -> Result<&mut FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.file)
    }

    /// The file object, in the process that made the object.
    fn file(&self) -> Result<&FileObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.file)
    }

    /// The identity of the file system, to change it, in the process that
    /// made the object.
    pub(super) fn file_system_mut(&mut self) -> Result<&mut FileSystemIdentity, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.file_system)
    }

    /// The identity of the file system, in the process that made the
    /// object.
    fn file_system(&self) -> Result<&FileSystemIdentity, uapi16_error> {
        self.process.check()?;
        Ok(&self.file_system)
    }

    /// What uapi16_file_object_set_user_name() does with the copy of the
    /// name it is given. None takes the name away.
    pub(super) fn set_user_name(&mut self, name: Option<String>) -> Result<(), uapi16_error> {
        self.inode_mut()?.set_user_name(name);
        self.texts.user_name.reset();
        Ok(())
    }

    /// What uapi16_file_object_user_name() stores.
    pub(super) fn user_name(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.user_name, self.inode()?.user_name())
    }

    /// What uapi16_file_object_set_group_name() does with the copy of the
    /// name it is given. None takes the name away.
    pub(super) fn set_group_name(&mut self, name: Option<String>) -> Result<(), uapi16_error> {
        self.inode_mut()?.set_group_name(name);
        self.texts.group_name.reset();
        Ok(())
    }

    /// What uapi16_file_object_group_name() stores.
    pub(super) fn group_name(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.group_name, self.inode()?.group_name())
    }

    /// What uapi16_file_object_set_inode_token() does:
    /// UAPI16_INODE_TOKEN_NONE is no token.
    pub(super) fn set_inode_token(&mut self, token: uapi16_inode_token_t) -> Result<(), uapi16_error> {
        let token = match token {
            UAPI16_INODE_TOKEN_NONE => None,
            token => NonZeroU64::new(token),
        };
        self.file_mut()?.set_inode_token(token);
        Ok(())
    }

    /// What uapi16_file_object_set_user_xattrs() does with the copy of the
    /// attributes it is given: the object lists them and no other, and None
    /// takes them away.
    pub(super) fn set_user_xattrs(&mut self, xattrs: Option<BTreeMap<String, Vec<u8>>>) -> Result<(), uapi16_error> {
        self.inode_mut()?.set_user_xattrs(xattrs);
        // The names that were handed out are those of the attributes it
        // listed before. The next call that hands one out makes them anew.
        self.texts.xattr_names.reset();
        Ok(())
    }

    /// What uapi16_file_object_add_user_xattr() does with the copies of the
    /// name and the value it is given.
    pub(super) fn add_user_xattr(&mut self, name: String, value: Vec<u8>) -> Result<(), uapi16_error> {
        let inode = self.inode_mut()?;
        let text = CString::new(name.as_str()).unwrap_or_default();
        inode.add_user_xattr(name, value);
        // The names that were handed out stay where they are, and the one
        // of a new attribute goes where it is in their order. A name has
        // no NUL, so the strings are in the order of the names.
        if let Some(names) = self.texts.xattr_names.get_mut() {
            if let Err(at) = names.search(|listed| listed.cmp(&text)) {
                names.insert(at, text);
            }
        }
        Ok(())
    }

    /// What uapi16_file_object_user_xattrs() does.
    pub(super) fn user_xattrs(&self) -> Result<usize, uapi16_error> {
        let xattrs = self.inode()?.user_xattrs().ok_or_else(uapi16_error::absent)?;
        Ok(xattrs.len())
    }

    /// What uapi16_file_object_user_xattr() stores: the extended attribute
    /// number `index`. The names are copied once for all of them, and an
    /// add copies the name it adds alone. A value is looked up by its name,
    /// so that going through all of them does not look at each one for
    /// every other.
    pub(super) fn user_xattr(&self, index: usize) -> Result<uapi16_xattr_t, uapi16_error> {
        let inode = self.file.inode();
        // What a call is given comes first, then the process, and the
        // names are made after both.
        if index >= inode.user_xattrs().map_or(0, |xattrs| xattrs.len()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let listed = || {
            let xattrs = inode.user_xattrs().into_iter().flatten();
            Runs::new(xattrs.map(|(name, _)| CString::new(name).unwrap_or_default()))
        };
        let name = self.texts.xattr_names.get_or_init(listed).get(index);
        let name = name.ok_or_else(uapi16_error::misuse)?;
        let value = name.to_str().ok().and_then(|name| inode.user_xattr_value(name));
        let value = value.unwrap_or_default();
        Ok(uapi16_xattr_t {
            name: name.as_ptr(),
            value: value.as_ptr().cast(),
            size: value.len(),
        })
    }

    /// What uapi16_file_object_set_extensions() does with the copies of the
    /// extension fields it is given: the object has them and no other.
    pub(super) fn set_extensions(
        &mut self,
        extensions: BTreeMap<ExtensionName, ExtensionValue>,
    ) -> Result<(), uapi16_error> {
        self.file_mut()?.set_extensions(extensions);
        // The strings that were handed out are those of the fields it had.
        // The next call that hands one out makes them anew.
        self.texts.extensions.reset();
        Ok(())
    }

    /// What uapi16_file_object_add_extension() does with the copies of the
    /// name and the value it is given.
    pub(super) fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.texts.extensions.added(&name);
        self.file.add_extension(name, value);
        Ok(())
    }

    /// What uapi16_file_object_extensions() stores.
    pub(super) fn extensions(&self) -> Result<usize, uapi16_error> {
        Ok(self.file()?.extensions().len())
    }

    /// What uapi16_file_object_extension() stores: extension field number
    /// `index`.
    pub(super) fn extension(&self, index: usize) -> Result<uapi16_extension_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        if index >= self.file.extensions().len() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.texts.extensions.field(self.file.extension_fields(), index)
    }

    /// What uapi16_file_object_extension_value() stores, for the name
    /// `name`, which the call was given as UTF-8.
    pub(super) fn extension_value(&self, name: &str) -> Result<*const c_char, uapi16_error> {
        self.process.check()?;
        self.texts.extensions.value_of(self.file.extension_fields(), name)
    }

    /// What uapi16_file_object_set_read_only() does.
    pub(super) fn set_read_only(&mut self, read_only: ReadOnlyNumber) -> Result<(), uapi16_error> {
        let read_only = uapi16_read_only_t::rust_of(read_only)?;
        self.inode_mut()?.set_read_only(read_only);
        Ok(())
    }

    /// What uapi16_file_object_set_inode_flags() does. A bit of `stated`
    /// past the int that FS_IOC_GETFLAGS gives is no flag of any library,
    /// and fails as one that is never valid. Any other bit that is none of
    /// the flags a manifest has fails as a flag a later library can have a
    /// field for. So no flag is dropped without a word.
    pub(super) fn set_inode_flags(&mut self, flags: uapi16_flags_t) -> Result<(), uapi16_error> {
        if flags.stated > u64::from(u32::MAX) {
            return Err(uapi16_error::misuse());
        }
        let known = uapi16_file_object::INODE_FLAGS
            .into_iter()
            .fold(0, |known, (flag, _, _)| known | u64::from(flag.bits()));
        if flags.stated & !known != 0 {
            return Err(uapi16_error::unknown());
        }
        let inode = self.inode_mut()?;
        for (flag, _, put) in uapi16_file_object::INODE_FLAGS {
            let flag = u64::from(flag.bits());
            put(inode, (flags.stated & flag != 0).then_some(flags.set & flag != 0));
        }
        Ok(())
    }

    /// What uapi16_file_object_inode_flags() stores: the flags the object
    /// states, and those of them that are set.
    pub(super) fn inode_flags(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let inode = self.inode()?;
        let mut flags = uapi16_flags_t::default();
        for (flag, get, _) in uapi16_file_object::INODE_FLAGS {
            if let Some(set) = get(inode) {
                let flag = u64::from(flag.bits());
                flags.stated |= flag;
                flags.set |= if set { flag } else { 0 };
            }
        }
        Ok(flags)
    }

    /// What uapi16_file_object_set_dos_attributes() does. A bit of `stated`
    /// that the call never takes fails as one that is never valid: the
    /// read-only attribute, which has a setter of its own, the bits that
    /// say what kind of entry a directory entry of FAT is, and those past
    /// its byte of attributes. Any other bit that is none of the attributes
    /// with a field fails as one a later library can have a field for. So
    /// no attribute is dropped without a word.
    pub(super) fn set_dos_attributes(&mut self, attributes: uapi16_flags_t) -> Result<(), uapi16_error> {
        // ATTR_VOLUME and ATTR_DIR, include/uapi/linux/msdos_fs.h: the
        // entry is the label of the volume, or a directory.
        const VOLUME: u64 = 0x08;
        const DIRECTORY: u64 = 0x10;
        let never = u64::from(DosAttributes::READ_ONLY) | VOLUME | DIRECTORY | !0xff;
        if attributes.stated & never != 0 {
            return Err(uapi16_error::misuse());
        }
        let known = uapi16_file_object::DOS_ATTRIBUTES
            .into_iter()
            .fold(0, |known, (attribute, _, _)| known | u64::from(attribute));
        if attributes.stated & !known != 0 {
            return Err(uapi16_error::unknown());
        }
        let object = self.file_mut()?;
        for (attribute, _, put) in uapi16_file_object::DOS_ATTRIBUTES {
            let attribute = u64::from(attribute);
            let set = attributes.set & attribute != 0;
            put(object, (attributes.stated & attribute != 0).then_some(set));
        }
        Ok(())
    }

    /// What uapi16_file_object_dos_attributes() stores: the attributes the
    /// object states, and those of them that are set.
    pub(super) fn dos_attributes(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let object = self.file()?;
        let mut attributes = uapi16_flags_t::default();
        for (attribute, get, _) in uapi16_file_object::DOS_ATTRIBUTES {
            if let Some(set) = get(object) {
                let attribute = u64::from(attribute);
                attributes.stated |= attribute;
                attributes.set |= if set { attribute } else { 0 };
            }
        }
        Ok(attributes)
    }

    /// What uapi16_file_object_set_symlink_target() does with the copy of
    /// the target it is given. The process is checked before the type of
    /// the object, which a call that sets the type changes: an object that
    /// is no symbolic link is no valid one for the call. None takes the
    /// target away.
    pub(super) fn set_symlink_target(&mut self, target: Option<Vec<u8>>) -> Result<(), uapi16_error> {
        self.file_mut()?.set_symlink_target(target)?;
        self.contents_changed();
        Ok(())
    }

    /// What uapi16_file_object_symlink_target() stores.
    pub(super) fn symlink_target(&self) -> Result<&[u8], uapi16_error> {
        self.file()?.symlink_target().ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_file_object_set_contents() does: the contents objects
    /// the caller hands over take the place of those the object has, in
    /// their order, and no places take them all away. What a call is given
    /// is checked first, then the process of the object and those of the
    /// contents objects, and the contents objects are taken only then.
    pub(super) fn set_contents(&mut self, contents: Handovers<'_, uapi16_contents_object>) -> Result<(), uapi16_error> {
        self.process.check()?;
        for given in contents.objects() {
            given.process.check()?;
        }
        let taken = contents.take().into_iter().map(|taken| {
            let uapi16_contents_object { contents, .. } = taken;
            contents
        });
        self.file.set_contents(taken.collect());
        self.contents_changed();
        Ok(())
    }

    /// What uapi16_file_object_add_contents_object() does: the contents object
    /// the caller hands over goes after those the object has. What a call is
    /// given is checked first, then the process of the object and that of
    /// the contents object, and the contents object is taken only then.
    pub(super) fn add_contents_object(
        &mut self,
        contents: Handover<'_, uapi16_contents_object>,
    ) -> Result<(), uapi16_error> {
        let given = contents.object().ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        given.process.check()?;
        let taken = contents.take().ok_or_else(uapi16_error::misuse)?;
        let uapi16_contents_object { contents, .. } = taken;
        let added = self.file.contents().len();
        self.file.add_contents_object(contents);
        // The strings of the sources that were handed out stay where they
        // are, and those of the new one go after them. Where the object had
        // no contents objects, the new one takes the place of the source of
        // its own name. The contents objects that were lent go, as they go
        // where the contents objects are set.
        match (self.texts.sources.get_mut(), self.file.source(added, Accept::NONE)) {
            (Some(texts), Some(source)) if added > 0 => texts.push(SourceTexts::from(&source)),
            _ => self.texts.sources.reset(),
        }
        self.lent.reset();
        Ok(())
    }

    /// Forgets what the object made of its contents objects for a caller,
    /// once they changed: the strings of the sources and the contents
    /// objects it lent. Each is made anew when a caller asks for it.
    fn contents_changed(&mut self) {
        self.texts.sources.reset();
        self.lent.reset();
    }

    /// The strings of the sources, see [`Texts`], made for all of them
    /// when a caller first asks for one. An object without contents
    /// objects has those of the source of a regular file, whatever its
    /// type: the file of its own name. So a change of the type changes
    /// none of them.
    fn source_texts(&self) -> &[SourceTexts] {
        let made = || {
            let object = &self.file;
            if object.contents().is_empty() {
                // The root's own name is the directory of the manifest,
                // which is no file.
                let name = object.name();
                let own = SourceTexts {
                    file: (!name.is_root()).then(|| CString::new(name.as_str()).unwrap_or_default()),
                    ..SourceTexts::default()
                };
                return vec![own];
            }
            let sources = (0..object.contents().len()).filter_map(|index| object.source(index, Accept::NONE));
            sources.map(|source| SourceTexts::from(&source)).collect()
        };
        self.texts.sources.get_or_init(made)
    }

    /// The source `source` of the object as C has it, with the strings of
    /// `texts`, those of all the sources.
    fn c_source(source: &Source<'_>, texts: &[SourceTexts]) -> uapi16_source_t {
        use uapi16_source_has_t as Has;
        use uapi16_source_kind_t as Kind;
        let none = || uapi16_sha256_digest_t {
            bytes: [0; UAPI16_SHA256_SIZE],
        };
        let hash = |sha256: Option<Sha256>| sha256.map(|sha256| uapi16_sha256_digest_t { bytes: sha256.into() });
        let size = |size: Option<u64>| size.unwrap_or_default();
        let texts = texts.get(source.index());
        let c_str = |text: Option<&CString>| text.map_or(ptr::null(), |text| text.as_ptr());
        let plan = source.plan();
        let location = source.location();
        let (kind, literal, literal_size): (Kind, *const c_void, usize) = match location {
            SourceLocation::File(_) | SourceLocation::NoFile => (Kind::UAPI16_SOURCE_KIND_FILE, ptr::null(), 0),
            SourceLocation::Url(_) => (Kind::UAPI16_SOURCE_KIND_URL, ptr::null(), 0),
            SourceLocation::Literal(bytes) => (Kind::UAPI16_SOURCE_KIND_LITERAL, bytes.as_ptr().cast(), bytes.len()),
        };
        // The root's own name is the directory of the manifest, which is no
        // file, so the source has none.
        let has = [
            (matches!(location, SourceLocation::File(_)), Has::UAPI16_SOURCE_HAS_FILE),
            (matches!(location, SourceLocation::Url(_)), Has::UAPI16_SOURCE_HAS_URL),
            (
                matches!(location, SourceLocation::Literal(_)),
                Has::UAPI16_SOURCE_HAS_LITERAL,
            ),
            (source.encoding().is_some(), Has::UAPI16_SOURCE_HAS_ENCODING),
            (source.encoded_size().is_some(), Has::UAPI16_SOURCE_HAS_ENCODED_SIZE),
            (source.encoded_sha256().is_some(), Has::UAPI16_SOURCE_HAS_ENCODED_SHA256),
            (source.original_size().is_some(), Has::UAPI16_SOURCE_HAS_ORIGINAL_SIZE),
            (
                source.original_sha256().is_some(),
                Has::UAPI16_SOURCE_HAS_ORIGINAL_SHA256,
            ),
            (plan.stored_size.is_some(), Has::UAPI16_SOURCE_HAS_STORED_SIZE),
            (plan.stored_sha256.is_some(), Has::UAPI16_SOURCE_HAS_STORED_SHA256),
            (plan.decoded_size.is_some(), Has::UAPI16_SOURCE_HAS_DECODED_SIZE),
            (plan.decoded_sha256.is_some(), Has::UAPI16_SOURCE_HAS_DECODED_SHA256),
            (plan.data_size.is_some(), Has::UAPI16_SOURCE_HAS_DATA_SIZE),
            (plan.data_sha256.is_some(), Has::UAPI16_SOURCE_HAS_DATA_SHA256),
        ];
        let flags = [
            (source.is_implied(), uapi16_source_flag_t::UAPI16_SOURCE_FLAG_IMPLIED),
            (plan.range, uapi16_source_flag_t::UAPI16_SOURCE_FLAG_RANGE),
            (plan.cut, uapi16_source_flag_t::UAPI16_SOURCE_FLAG_CUT),
        ];
        let has = has.into_iter().filter(|&(there, _)| there);
        let flags = flags.into_iter().filter(|&(set, _)| set);
        uapi16_source_t {
            mask: has.fold(0, |mask, (_, bit)| mask | bit as u64),
            index: source.index(),
            kind: kind as SourceKindNumber,
            flags: flags.fold(0, |flags, (_, flag)| flags | flag as u64),
            refused: uapi16_refused_t::from(source.refused_with(&plan)) as RefusedNumber,
            file: c_str(texts.and_then(|texts| texts.file.as_ref())),
            url: c_str(texts.and_then(|texts| texts.url.as_ref())),
            n_http_headers: source.http_headers().len(),
            literal,
            literal_size,
            encoding: c_str(texts.and_then(|texts| texts.encoding.as_ref())),
            encoded_size: size(source.encoded_size()),
            encoded_sha256: hash(source.encoded_sha256()).unwrap_or_else(none),
            original_size: size(source.original_size()),
            original_sha256: hash(source.original_sha256()).unwrap_or_else(none),
            offset: source.offset(),
            stored_offset: plan.stored_offset,
            stored_size: size(plan.stored_size),
            stored_sha256: hash(plan.stored_sha256).unwrap_or_else(none),
            decoded_size: size(plan.decoded_size),
            decoded_sha256: hash(plan.decoded_sha256).unwrap_or_else(none),
            cut_offset: plan.cut_offset,
            data_size: size(plan.data_size),
            data_sha256: hash(plan.data_sha256).unwrap_or_else(none),
        }
    }

    /// What uapi16_file_object_next_source() does: stores the first source
    /// at `*cursor` or after it whose kind is in `accept`, judged by the
    /// rest of `accept`, and moves the cursor past it. Whether there was
    /// one. The cursor is the number of the source to look at next.
    pub(super) fn next_source(
        &self,
        accept: Accept,
        cursor: &mut usize,
        out: SourceOut<'_>,
    ) -> Result<bool, uapi16_error> {
        let object = self.file()?;
        let mut next = (*cursor..object.source_count()).filter_map(|index| object.source(index, accept));
        let Some(source) = next.find(|source| accept.contains(source.kind())) else {
            return Ok(false);
        };
        out.store(uapi16_file_object::c_source(&source, self.source_texts()));
        *cursor = source.index() + 1;
        Ok(true)
    }

    /// What uapi16_file_object_source_http_header() stores: header field
    /// number `index` of the URL of source number `source_index`.
    pub(super) fn source_http_header(
        &self,
        source_index: usize,
        index: usize,
    ) -> Result<uapi16_http_header_t, uapi16_error> {
        // What a call is given comes first, then the process, and the
        // strings are made after both.
        let source = self.file.source(source_index, Accept::NONE);
        if source.is_none_or(|source| index >= source.http_headers().len()) {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        let texts = self.source_texts().get(source_index);
        let field = texts.and_then(|texts| texts.http_headers.get(index));
        let (name, value) = field.ok_or_else(uapi16_error::misuse)?;
        Ok(uapi16_http_header_t {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
    }

    /// What uapi16_file_object_contents() does.
    pub(super) fn contents(&self) -> Result<usize, uapi16_error> {
        Ok(self.file()?.contents().len())
    }

    /// What uapi16_file_object_contents_object() stores: contents object
    /// number `index` as the object lends it. It is made when a caller first
    /// asks for it, and stays where it is until the contents objects change.
    pub(super) fn contents_object(&self, index: usize) -> Result<&uapi16_contents_object, uapi16_error> {
        // What a call is given comes first, then the process.
        let contents = self.file.contents().get(index).ok_or_else(uapi16_error::misuse)?;
        self.process.check()?;
        let count = self.file.contents().len();
        let lent = self.lent.get_or_init(|| (0..count).map(|_| OnceBox::new()).collect());
        let place = lent
            .get(index)
            .expect("the contents objects that are lent go with every change of them");
        Ok(place.get_or_init(|| uapi16_contents_object::from(contents.clone())))
    }

    /// What uapi16_file_object_set_fs_label() does with the copy of the
    /// label it is given. None takes the label away.
    pub(super) fn set_fs_label(&mut self, label: Option<String>) -> Result<(), uapi16_error> {
        self.file_system_mut()?.set_label(label);
        self.texts.fs_label.reset();
        Ok(())
    }

    /// What uapi16_file_object_fs_label() stores.
    pub(super) fn fs_label(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.texts.fs_label, self.file_system()?.label())
    }

    /// Changes the `gpt` fields of the object with `change`, in the process
    /// that made it. An object that describes no partition gets one with
    /// none of them first, which is no partition either, see
    /// FileObject::gpt().
    fn change_gpt(&mut self, change: impl FnOnce(&mut GptPartition)) -> Result<(), uapi16_error> {
        change(self.file_mut()?.gpt_or_insert_default());
        Ok(())
    }

    /// The `gpt` fields of the object, in the process that made it: None
    /// where it describes no partition.
    fn gpt(&self) -> Result<Option<&GptPartition>, uapi16_error> {
        Ok(self.file()?.gpt())
    }

    /// What `field` reads of the `gpt` fields of the object, in the process
    /// that made it: -ENODATA where the object does not have that field.
    fn gpt_field<T>(&self, field: impl FnOnce(&GptPartition) -> Option<T>) -> Result<T, uapi16_error> {
        self.gpt()?.and_then(field).ok_or_else(uapi16_error::absent)
    }

    /// What uapi16_file_object_set_gpt_label() does with the copy of the
    /// label it is given. None takes the label away.
    fn set_gpt_label(&mut self, label: Option<String>) -> Result<(), uapi16_error> {
        self.change_gpt(|gpt| gpt.set_label(label))?;
        self.texts.gpt_label.reset();
        Ok(())
    }

    /// What uapi16_file_object_gpt_label() stores. A label with a NUL,
    /// which C can't take, is none.
    fn gpt_label(&self) -> Result<*const c_char, uapi16_error> {
        let label = self.gpt()?.and_then(GptPartition::label);
        Texts::stored(&self.texts.gpt_label, label)
    }

    /// What uapi16_file_object_set_gpt_named_flags() does. A bit of
    /// `stated` that is no flag with a field of its own fails, so a flag
    /// that is not one of them is never dropped without a word: the flag
    /// readOnly as a bit the call never takes, since it has a setter of
    /// its own, and any other as one a later library can have a field for.
    pub(super) fn set_gpt_named_flags(&mut self, flags: uapi16_flags_t) -> Result<(), uapi16_error> {
        if flags.stated & uapi16_gpt_flag_t::UAPI16_GPT_FLAG_READ_ONLY as u64 != 0 {
            return Err(uapi16_error::misuse());
        }
        let named = uapi16_file_object::GPT_FLAGS
            .into_iter()
            .fold(0, |named, (flag, _, _)| named | flag as u64);
        if flags.stated & !named != 0 {
            return Err(uapi16_error::unknown());
        }
        self.change_gpt(|gpt| {
            for (flag, _, put) in uapi16_file_object::GPT_FLAGS {
                let flag = flag as u64;
                put(gpt, (flags.stated & flag != 0).then_some(flags.set & flag != 0));
            }
        })
    }

    /// What uapi16_file_object_gpt_named_flags() stores: the flags with a
    /// field of their own that the object has, and those of them that are
    /// set.
    fn gpt_named_flags(&self) -> Result<uapi16_flags_t, uapi16_error> {
        let gpt = self.gpt()?;
        let mut flags = uapi16_flags_t::default();
        for (flag, get, _) in uapi16_file_object::GPT_FLAGS {
            if let Some(set) = gpt.and_then(get) {
                let flag = flag as u64;
                flags.stated |= flag;
                flags.set |= if set { flag } else { 0 };
            }
        }
        Ok(flags)
    }

    /// What uapi16_file_object_set_gpt_disk_uuid() does with the UUID it
    /// was given, or with None for NULL.
    fn set_gpt_disk_uuid(&mut self, uuid: Option<Uuid>) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.gpt_disk_uuid = uuid;
        Ok(())
    }

    /// What uapi16_file_object_gpt_disk_uuid() stores.
    fn gpt_disk_uuid(&self) -> Result<[u8; UAPI16_UUID_SIZE], uapi16_error> {
        self.process.check()?;
        let uuid = self.gpt_disk_uuid.ok_or_else(uapi16_error::absent)?;
        Ok(*uuid.as_bytes())
    }

    /// The features of an object that lists none: the default ones on the
    /// root, as a manifest that lists none records them, and none on any
    /// other object, which has features only where a setter gave it some.
    fn unlisted_features(&self) -> Features {
        if self.is_root() {
            Features::DEFAULT
        } else {
            Features::NONE
        }
    }

    /// The features the object records, as uapi16_file_object_has_feature()
    /// answers for them: those it lists, or those of an object that lists
    /// none.
    pub(super) fn recorded_features(&self) -> Features {
        self.features.unwrap_or_else(|| self.unlisted_features())
    }

    /// What uapi16_file_object_set_features() does with the features of its
    /// list. Those of an object that lists none take the list away, as every
    /// setter takes its field away with what the object has without it.
    pub(super) fn set_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.features = (features != self.unlisted_features()).then_some(features);
        Ok(())
    }

    /// What uapi16_file_object_add_feature() does with the feature with the
    /// number `feature`.
    pub(super) fn add_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::added(feature)?;
        self.set_features(self.recorded_features() | feature)
    }

    /// What uapi16_file_object_remove_feature() does with the feature with
    /// the number `feature`. One that this library doesn't have is off
    /// anyway.
    pub(super) fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::removed(feature)?;
        let kept = self.recorded_features().without(feature.unwrap_or(Features::NONE));
        self.set_features(kept)
    }

    /// What uapi16_file_object_set_order() does.
    pub(super) fn set_order(&mut self, order: OrderNumber) -> Result<(), uapi16_error> {
        let order = uapi16_order_t::rust_of(order)?;
        self.process.check()?;
        self.order = order;
        Ok(())
    }

    /// What uapi16_file_object_order() stores.
    pub(super) fn order(&self) -> Result<uapi16_order_t, uapi16_error> {
        self.process.check()?;
        let order = self.order.ok_or_else(uapi16_error::absent)?;
        Ok(uapi16_order_t::from(Some(order)))
    }

    /// What uapi16_file_object_set_complete() does.
    pub(super) fn set_complete(&mut self, complete: CompleteNumber) -> Result<(), uapi16_error> {
        let complete = uapi16_complete_t::rust_of(complete)?;
        self.process.check()?;
        self.complete = complete;
        Ok(())
    }

    /// What uapi16_file_object_complete() stores.
    pub(super) fn complete(&self) -> Result<uapi16_complete_t, uapi16_error> {
        self.process.check()?;
        Ok(uapi16_complete_t::from(self.complete))
    }

    /// Changes when the object may be used with `change`, in the process
    /// that made it. The root keeps its window where any other object
    /// does.
    fn change_validity_window(&mut self, change: impl FnOnce(&mut ValidityWindow)) -> Result<(), uapi16_error> {
        change(self.file_mut()?.validity_window_mut());
        Ok(())
    }

    /// When the object may be used, as its own fields say, in the process
    /// that made it. What it inherits is not in them.
    fn validity_window(&self) -> Result<ValidityWindow, uapi16_error> {
        Ok(self.file()?.validity_window())
    }

    /// What uapi16_file_object_set_validity() does.
    pub(super) fn set_validity(&mut self, validity: ValidityNumber) -> Result<(), uapi16_error> {
        let validity = uapi16_validity_t::rust_of(validity)?;
        self.change_validity_window(|window| window.set_validity(validity))
    }

    /// What uapi16_file_object_has_stated_feature() answers for: the
    /// features of the fields of a file object, which it keeps as a set,
    /// and of those only the root has. A root file object knows the features
    /// of the second. It gets them without what is in them, and gets no
    /// inode attributes, which the file object counts itself: a field that
    /// is there states its feature, whatever it holds. So the call copies
    /// neither the extended attributes nor the label of an object, however
    /// large they are. An object without any field that only the root has
    /// states no feature of one, and no root is asked: that is every file
    /// object of a manifest but one.
    pub(super) fn stated_features(&self) -> Features {
        if self.root_only_field().is_none() {
            return self.file.stated_features();
        }
        let mut root = RootObject::default();
        let identity = root.file_system_mut();
        identity.set_uuid(self.file_system.uuid());
        let label = self.file_system.label();
        let stated_label = label.filter(|_| !self.file_system.filled_in.contains(Field::FsLabel));
        identity.set_label(stated_label.map(|_| String::new()));
        identity.set_fat_serial(self.file_system.fat_serial());
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        self.file.stated_features() | root.stated_features()
    }

    /// What uapi16_file_object_retain_features() does. What only the root
    /// has is kept next to the file object, so it goes through a root file
    /// object for that, which knows the features of its fields. A string
    /// the object handed out stays where it is as long as its field does.
    pub(super) fn retain_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        let had_contents = self.file.contents().len();
        self.file.retain_features(features);
        let mut root = RootObject::default();
        *root.file_system_mut() = mem::take(&mut self.file_system);
        root.set_gpt_disk_uuid(self.gpt_disk_uuid);
        root.retain_features(features);
        self.file_system = mem::take(root.file_system_mut());
        self.gpt_disk_uuid = root.gpt_disk_uuid();
        let inode = self.file.inode();
        if inode.user_name().is_none() {
            self.texts.user_name.reset();
        }
        if inode.group_name().is_none() {
            self.texts.group_name.reset();
        }
        if inode.user_xattrs().is_none() {
            // No attribute is left, so no name is handed out before one is
            // added, which has the names made anew. This frees the old ones
            // early.
            self.texts.xattr_names.reset();
        }
        if self.file_system.label().is_none() {
            self.texts.fs_label.reset();
        }
        if self.file.gpt().and_then(GptPartition::label).is_none() {
            self.texts.gpt_label.reset();
        }
        // The target of a symbolic link goes without its feature, and the
        // strings of its source and the contents object that was lent with
        // it.
        if self.file.contents().len() != had_contents {
            self.contents_changed();
        }
        Ok(())
    }

    /// What uapi16_file_object_check_validity() does. The window of the
    /// root is that of its manifest, which a root file object checks. It
    /// gets the window and nothing else, so the check copies none of the
    /// object's fields.
    pub(super) fn check_validity(&self, now_usec: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        if self.is_root() {
            let mut root = RootObject::default();
            root.set_validity_window(self.file.validity_window());
            root.check_validity(now_usec)?;
        } else {
            self.file.check_validity(now_usec)?;
        }
        Ok(())
    }
}

/// uapi16_file_object_new() creates a file object for a regular file named
/// `name`, with no other fields set, and stores it in `*ret_object`. `name`
/// is the path of the file below the root of the tree, as in a manifest:
/// components separated by single slashes, none of them empty, "." or
/// "..". An empty name creates the root: a directory that records the
/// default features and declares the code point order, and has no other
/// fields. With that order, uapi16_writer_write_file() refuses file objects
/// that are out of order, which includes duplicate names. A caller that
/// writes file objects in its own order sets the order to
/// UAPI16_ORDER_NONE with uapi16_file_object_set_order().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or is not a
///   name that a manifest can hold. uapi16_error_name_problem() returns the
///   reason.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_new(
    name: *const c_char,
    ret_object: *mut *mut uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = NameBuf::from_text(name);
    let made = if !ret_object.is_null() && reterr_error.is_clear() {
        name.map(uapi16_file_object::new)
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_object` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_file_object::returned(made, ret_object, reterr_error) }
}

/// uapi16_file_object_free() frees `object`. `object` may be NULL. The root
/// of a reader belongs to the reader and must not be freed with
/// uapi16_file_object_free().
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_file_object_free(object: *mut uapi16_file_object) -> *mut uapi16_file_object {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_file_object::free(object) }
}

/// uapi16_file_object_set_name() sets the name of the file to `name`, which
/// it checks as uapi16_file_object_new() does. To add a file with several
/// names, a caller can add the object, set the next name, and add it again.
/// A name that is refused leaves the object unchanged.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is NULL, or is not a
///   name that a manifest can hold. uapi16_error_name_problem() returns the
///   reason.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The object is the root, or
///   `name` is empty.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_name(
    object: *mut uapi16_file_object,
    name: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = NameBuf::from_text(name);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { object.as_mut() };
    let set = match object {
        Some(object) if reterr_error.is_clear() => name.and_then(|name| object.set_name(name)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// uapi16_file_object_name() stores the name of the file in `*ret_name`:
/// its path below the root. The name of the root is the empty string.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_name(
    object: *const uapi16_file_object,
    ret_name: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_name` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_name, uapi16_file_object::name) }
}

/// uapi16_file_object_set_type() sets the type of the file from `st_mode`,
/// as stat(2) reports it: S_IFREG, S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR,
/// S_IFBLK or S_IFSOCK. It reads only the S_IFMT bits. If the type has
/// data, the object again fills in the size and the hash that its contents
/// objects imply, as a reader does.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `st_mode & S_IFMT` is none of S_IFREG, S_IFDIR, S_IFLNK,
///   S_IFIFO, S_IFCHR, S_IFBLK and S_IFSOCK.
/// - EINVAL: The object is the root, and `st_mode` is not S_IFDIR.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_type(object: *mut uapi16_file_object, st_mode: u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_type(st_mode)) }
}

/// uapi16_file_object_type() stores the type of the file in `*ret_type`, as
/// the S_IFMT bits of an `st_mode`. An object that was given no type is a
/// regular file.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_type(
    object: *const uapi16_file_object,
    ret_type: *mut u32,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_type` is NULL or valid for the
    // write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_type, |object| Ok(object.file()?.inode_type().st_mode())) }
}

/// uapi16_file_object_set_mode() sets the access mode from `st_mode`, as
/// stat(2) reports it: the permission bits with the set-user-ID,
/// set-group-ID and sticky bits. It ignores the S_IFMT bits.
/// UAPI16_MODE_NONE removes the mode.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `st_mode` has a bit outside 07777 and S_IFMT, and is not
///   UAPI16_MODE_NONE.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_mode(object: *mut uapi16_file_object, st_mode: u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_mode(st_mode)) }
}

/// uapi16_file_object_mode() stores the access mode in `*ret_mode`: the
/// permission bits with the set-user-ID, set-group-ID and sticky bits,
/// without the S_IFMT bits.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no mode.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_mode(
    object: *const uapi16_file_object,
    ret_mode: *mut u32,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_mode` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_mode, |object| {
            object.inode()?.mode().map(Mode::bits).ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_uid() sets the user ID of the owner of the file
/// to `uid`. UAPI16_ID_NONE removes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_uid(object: *mut uapi16_file_object, uid: u32) -> c_int {
    let uid = (uid != UAPI16_ID_NONE).then_some(uid);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.inode_mut().map(|inode| inode.set_uid(uid))) }
}

/// uapi16_file_object_uid() stores the user ID of the owner of the file in
/// `*ret_uid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no user ID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_uid(object: *const uapi16_file_object, ret_uid: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_uid` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_uid, |object| {
            object.inode()?.uid().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_gid() sets the group ID of the owner of the file
/// to `gid`. UAPI16_ID_NONE removes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gid(object: *mut uapi16_file_object, gid: u32) -> c_int {
    let gid = (gid != UAPI16_ID_NONE).then_some(gid);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.inode_mut().map(|inode| inode.set_gid(gid))) }
}

/// uapi16_file_object_gid() stores the group ID of the owner of the file in
/// `*ret_gid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no group ID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gid(object: *const uapi16_file_object, ret_gid: *mut u32) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gid` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gid, |object| {
            object.inode()?.gid().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_user_name() sets the name of the user that owns
/// the file to `name`. If `name` is NULL, it removes the name.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_user_name(
    object: *mut uapi16_file_object,
    name: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = name.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_user_name(name?)) }
}

/// uapi16_file_object_user_name() stores the name of the user that owns the
/// file in `*ret_user_name`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no user name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_user_name(
    object: *const uapi16_file_object,
    ret_user_name: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_user_name` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_user_name, uapi16_file_object::user_name) }
}

/// uapi16_file_object_set_group_name() sets the name of the group that owns
/// the file to `name`. If `name` is NULL, it removes the name.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_group_name(
    object: *mut uapi16_file_object,
    name: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    let name = name.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_group_name(name?)) }
}

/// uapi16_file_object_group_name() stores the name of the group that owns
/// the file in `*ret_group_name`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no group name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_group_name(
    object: *const uapi16_file_object,
    ret_group_name: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_group_name` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_group_name, uapi16_file_object::group_name) }
}

/// uapi16_file_object_set_mtime_nsec() sets the modification time of the
/// file to `nsec` nanoseconds since the Epoch. UAPI16_TIME_NONE removes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_mtime_nsec(object: *mut uapi16_file_object, nsec: u64) -> c_int {
    let nsec = (nsec != UAPI16_TIME_NONE).then_some(nsec);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.inode_mut().map(|inode| inode.set_mtime_nsec(nsec))
        })
    }
}

/// uapi16_file_object_mtime_nsec() stores the modification time of the file
/// in `*ret_mtime_nsec`, in nanoseconds since the Epoch.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no modification time.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_mtime_nsec(
    object: *const uapi16_file_object,
    ret_mtime_nsec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_mtime_nsec` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_mtime_nsec, |object| {
            object.inode()?.mtime_nsec().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_size() sets the size of the data of the file to
/// `size` bytes. The size of a symbolic link is the length of its target.
/// UAPI16_SIZE_NONE removes the size. The object then again fills in the
/// size that its contents objects imply, as a reader does, so the object
/// can still have a size afterwards.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_size(object: *mut uapi16_file_object, size: u64) -> c_int {
    let size = size_in(size);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_size(size))) }
}

/// uapi16_file_object_size() stores the size of the data of the file in
/// `*ret_size`, in bytes.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no size.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_size(object: *const uapi16_file_object, ret_size: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_size` is NULL or valid for the
    // write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_size, |object| {
            object.file()?.size().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_sha256() sets the SHA-256 hash of the data of the
/// file to the hash at `sha256`. If `sha256` is NULL, it removes the hash.
/// The object then again fills in the size and the hash that its contents
/// objects imply, as a reader does.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_sha256(
    object: *mut uapi16_file_object,
    sha256: *const uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `sha256` is NULL or valid for the
    // read of a hash, which is its bytes.
    let sha256 = unsafe { sha256.cast::<[u8; UAPI16_SHA256_SIZE]>().as_ref() };
    let sha256 = sha256.map(|sha256| Sha256::from(*sha256));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_sha256(sha256))) }
}

/// uapi16_file_object_sha256() stores the SHA-256 hash of the data of the
/// file in `*ret_sha256`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no hash.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_sha256(
    object: *const uapi16_file_object,
    ret_sha256: *mut uapi16_sha256_digest_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_sha256` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_sha256.cast::<[u8; UAPI16_SHA256_SIZE]>(), |object| {
            object
                .file()?
                .sha256()
                .map(<[u8; Sha256::SIZE]>::from)
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_major() sets the major number of a device node to
/// `major`. UAPI16_DEVICE_NONE removes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_major(object: *mut uapi16_file_object, major: u64) -> c_int {
    let major = (major != UAPI16_DEVICE_NONE).then_some(major);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_major(major))) }
}

/// uapi16_file_object_major() stores the major number of a device node in
/// `*ret_major`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no major number.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_major(
    object: *const uapi16_file_object,
    ret_major: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_major` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_major, |object| {
            object.file()?.major().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_minor() sets the minor number of a device node to
/// `minor`. UAPI16_DEVICE_NONE removes it.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_minor(object: *mut uapi16_file_object, minor: u64) -> c_int {
    let minor = (minor != UAPI16_DEVICE_NONE).then_some(minor);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.file_mut().map(|file| file.set_minor(minor))) }
}

/// uapi16_file_object_minor() stores the minor number of a device node in
/// `*ret_minor`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no minor number.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_minor(
    object: *const uapi16_file_object,
    ret_minor: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_minor` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_minor, |object| {
            object.file()?.minor().ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_inode_token() sets the inode token of the file to
/// `token`. The file objects with the same token are names of one file. Any
/// nonzero number is a token, and UAPI16_INODE_TOKEN_NONE, which is 0,
/// removes the token. uapi16_manifest_writer_add_object() accepts any
/// tokens and numbers the files as the specification requires.
/// uapi16_writer_write_file() writes the token unchanged, so its caller must
/// number the files itself, from 1, in the order in which they first appear
/// in the manifest.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_inode_token(
    object: *mut uapi16_file_object,
    token: uapi16_inode_token_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_inode_token(token)) }
}

/// uapi16_file_object_inode_token() stores the inode token of the file in
/// `*ret_inode_token`. A reader does not compare the file objects with the
/// same token, see uapi16_reader(3).
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no token, so its file has no other name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_inode_token(
    object: *const uapi16_file_object,
    ret_inode_token: *mut uapi16_inode_token_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_inode_token` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_inode_token, |object| {
            let token = object.file()?.inode_token().map(NonZeroU64::get);
            token.ok_or_else(uapi16_error::absent)
        })
    }
}

/// Summary: get and set the extended attributes of a file object
///
/// Page: These functions get and set the extended attributes of a
/// uapi16_file_object(3). A manifest holds only those of the user
/// namespace.
///
/// uapi16_file_object_set_user_xattrs() replaces the extended attributes of
/// the user namespace that the object states with the `n_xattrs`
/// attributes at `xattrs`. If `xattrs` is NULL, the object no longer states
/// anything about extended attributes, regardless of `n_xattrs`. If `xattrs`
/// is not NULL and `n_xattrs` is 0, the object states that the file has
/// none. The names do not include the "user." prefix. The function checks
/// each attribute as uapi16_file_object_add_user_xattr() checks its
/// arguments. On failure, the object is unchanged. `xattrs` may point to
/// names and values that the object itself returned.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: An attribute has a name that is NULL or not UTF-8, or a value
///   that is NULL with a size that is not 0, or a size that is larger than
///   PTRDIFF_MAX.
/// - EINVAL: Two attributes have the same name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_user_xattrs(
    object: *mut uapi16_file_object,
    xattrs: *const uapi16_xattr_t,
    n_xattrs: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `xattrs` is NULL, or aligned and
    // valid for the read of `n_xattrs` attributes unless that count is 0 or
    // more than anything in memory holds. Their names are strings, their
    // values are valid for the read of their sizes, and none of it changes
    // during the call, but for what the call frees itself.
    let xattrs = unsafe { Xattrs::new(xattrs, n_xattrs) };
    let xattrs = xattrs.copy();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_user_xattrs(xattrs?)) }
}

/// uapi16_file_object_add_user_xattr() adds the extended attribute `name` of
/// the user namespace with the `size` bytes at `value` as its value, or sets
/// the value if the object already has the attribute. `name` does not
/// include the "user." prefix. Afterwards the object states its extended
/// attributes.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is NULL or not UTF-8.
/// - EINVAL: `value` is NULL and `size` is not 0, or `size` is larger than
///   PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_add_user_xattr(
    object: *mut uapi16_file_object,
    name: *const c_char,
    value: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `value` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let value = unsafe { Bytes::new(value, size) };
    let (name, value) = (text_in(name), value.get());
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.add_user_xattr(name?, value?)) }
}

/// uapi16_file_object_user_xattrs() stores the number of extended
/// attributes of the user namespace that the object states in `*ret_count`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object does not state the extended attributes.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_user_xattrs(
    object: *const uapi16_file_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_count, |object| object.user_xattrs()) }
}

/// uapi16_file_object_user_xattr() stores the extended attribute at `index`
/// in `*ret_user_xattr`, counting from 0 in the order of the names. The name
/// and the value belong to the object, and stay valid until its extended
/// attributes change or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_file_object_user_xattrs() stores, or the object does not state
///   the extended attributes.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_user_xattr(
    object: *const uapi16_file_object,
    index: usize,
    ret_user_xattr: *mut uapi16_xattr_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_user_xattr` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_user_xattr, |object| object.user_xattr(index)) }
}

/// Summary: get and set the extension fields of a file object
///
/// Page: These functions get and set the extension fields of a
/// uapi16_file_object(3), the fields that a vendor adds to it.
///
/// uapi16_file_object_set_extensions() replaces the extension fields of the
/// object with the `n_extensions` fields at `extensions`. If `extensions` is
/// NULL or `n_extensions` is 0, the object has no extension fields
/// afterwards. The function checks each field as
/// uapi16_file_object_add_extension() checks its arguments. On failure, the
/// object is unchanged. `extensions` may point to names and values that the
/// object itself returned.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): A field has a name or a value
///   that uapi16_file_object_add_extension() refuses, or two fields have the
///   same name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_extensions(
    object: *mut uapi16_file_object,
    extensions: *const uapi16_extension_t,
    n_extensions: usize,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `extensions` is NULL, or aligned and
    // valid for the read of `n_extensions` extension fields unless that count
    // is 0 or more than anything in memory holds. Their names and values are
    // strings, and none of it changes during the call, but for what the call
    // frees itself.
    let extensions = unsafe { ExtensionList::new(extensions, n_extensions) };
    let extensions = extensions.copy();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { object.as_mut() };
    let set = match object {
        Some(object) if reterr_error.is_clear() => extensions.and_then(|extensions| object.set_extensions(extensions)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(set)
}

/// uapi16_file_object_add_extension() adds the extension field `name` with
/// the JSON text `value` as its value, or sets the value if the object
/// already has the field. The object keeps the value without the whitespace
/// between its tokens. The name of an extension field has the form
/// x<Vendor>Foobar: an x, an ASCII capital letter, and then any ASCII
/// characters. It contains no control character. The value is one JSON
/// value that a reader accepts, other than null. To remove a field, call
/// uapi16_file_object_set_extensions() without it.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` or `value` is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `name` is not the name of an
///   extension field. uapi16_error_name_problem() returns
///   UAPI16_NAME_PROBLEM_NOT_UTF8 for a name that is not UTF-8,
///   UAPI16_NAME_PROBLEM_CONTROL_CHARACTER for a name of the form that
///   contains a control character, and 0 for any other.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `value` is the JSON literal
///   null, or is not a single JSON value that a reader accepts.
///   uapi16_error_manifest_problem() returns the rule that it breaks, and
///   the message names the byte.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_add_extension(
    object: *mut uapi16_file_object,
    name: *const c_char,
    value: *const c_char,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `name` and `value` are NULL or
    // strings that do not change during the call.
    let (name, value) = unsafe { (Text::new(name), Text::new(value)) };
    let field = extension_in(name, value);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    let object = unsafe { object.as_mut() };
    let added = match object {
        Some(object) if reterr_error.is_clear() => field.and_then(|(name, value)| object.add_extension(name, value)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// uapi16_file_object_extensions() stores the number of extension fields of
/// the object in `*ret_count`.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_extensions(
    object: *const uapi16_file_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_count, uapi16_file_object::extensions) }
}

/// uapi16_file_object_extension() stores the extension field at `index` in
/// `*ret_extension`, counting from 0 in the order of the names. The name
/// and the value belong to the object, and stay valid until its extension
/// fields change or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_file_object_extensions() stores.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_extension(
    object: *const uapi16_file_object,
    index: usize,
    ret_extension: *mut uapi16_extension_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_extension` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_extension, |object| object.extension(index)) }
}

/// uapi16_file_object_extension_value() stores the value of the extension
/// field `name` in `*ret_value`. The value belongs to the object, and stays
/// valid until its extension fields change or the object is freed.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is NULL or not UTF-8.
/// - ENODATA: The object has no extension field of that name.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_extension_value(
    object: *const uapi16_file_object,
    name: *const c_char,
    ret_value: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: the call changes nothing and makes strings of the object for
    // the caller, which frees none, so nothing frees the string while it is
    // borrowed, also where it is one that the object handed out.
    let name = unsafe { name.borrow() }.ok_or_else(uapi16_error::misuse);
    let name = name.and_then(|name| name.to_str().map_err(|_| uapi16_error::misuse()));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_value` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_value, |object| object.extension_value(name?)) }
}

/// Summary: get and set the read-only state, inode flags and DOS attributes
/// of a file object
///
/// Page: These functions get and set the read-only state, the inode flags
/// and the DOS attributes of a uapi16_file_object(3).
///
/// uapi16_file_object_set_read_only() sets whether the file is read-only,
/// to UAPI16_READ_ONLY_YES or UAPI16_READ_ONLY_NO.
/// UAPI16_READ_ONLY_UNSTATED removes the field. The field also sets the DOS
/// read-only attribute.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `read_only` is none of the values of uapi16_read_only_t.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_read_only(
    object: *mut uapi16_file_object,
    read_only: ReadOnlyNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_read_only(read_only)) }
}

/// uapi16_file_object_read_only() stores whether the file is read-only in
/// `*ret_read_only`: UAPI16_READ_ONLY_NO or UAPI16_READ_ONLY_YES.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object does not state whether the file is read-only.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_read_only(
    object: *const uapi16_file_object,
    ret_read_only: *mut ReadOnlyNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_read_only` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_read_only, |object| {
            let read_only = object.inode()?.read_only().ok_or_else(uapi16_error::absent)?;
            Ok(uapi16_read_only_t::from(Some(read_only)) as ReadOnlyNumber)
        })
    }
}

/// uapi16_file_object_is_dos_read_only() returns whether the file gets the
/// read-only attribute on a file system with DOS attributes, such as FAT:
/// the read-only state of the object or, if the object has none, whether
/// its mode gives nobody write permission. An object with neither is not
/// read-only. The specification lets the mode stand in for the read-only
/// state only for the DOS attribute, and only if the manifest does not
/// record UAPI16_FEATURE_READ_ONLY. If it records it, an object without a
/// read-only state is not read-only, and a reader fills that in. The
/// read-only flag of a GPT partition, UAPI16_GPT_FLAG_READ_ONLY, follows
/// the read-only state alone.
///
/// Return value: true if the file gets the read-only attribute, and false
/// otherwise, including when `object` is NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_file_object_is_dos_read_only(object: *const uapi16_file_object) -> bool {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    object.is_some_and(|object| object.file.inode().is_dos_read_only())
}

/// uapi16_file_object_set_inode_flags() sets the Linux inode flags, as the
/// FS_IOC_GETFLAGS ioctl(2) reports them, see FS_IOC_SETFLAGS(2const). The
/// bits in `flags.stated` are the flags that the object states, and the
/// bits in `flags.set` are those of them that are set. A manifest can
/// record FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NOCOW_FL and
/// FS_NODUMP_FL. The function ignores the bits of `flags.set` that are not
/// in `flags.stated`, and removes the flags that are not in `flags.stated`
/// from the object. So the caller sets in `flags.stated` only the flags
/// that it means to state.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `flags.stated` has a bit above bit 31 set.
/// - EOPNOTSUPP: `flags.stated` has a bit set that is none of the flags
///   above.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_inode_flags(
    object: *mut uapi16_file_object,
    flags: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_inode_flags(flags)) }
}

/// uapi16_file_object_inode_flags() stores in `*ret_inode_flags` the Linux
/// inode flags that the object states, and those of them that are set. For
/// an object that states no flag, the function stores 0 in both.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_inode_flags(
    object: *const uapi16_file_object,
    ret_inode_flags: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_inode_flags` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_inode_flags, uapi16_file_object::inode_flags) }
}

/// uapi16_file_object_set_dos_attributes() sets the DOS attributes hidden,
/// system and archive, as the bits of a FAT directory entry: 0x02, 0x04 and
/// 0x20. The bits in `attributes.stated` are the attributes that the object
/// states, and the bits in `attributes.set` are those of them that are set.
/// The function ignores the bits of `attributes.set` that are not in
/// `attributes.stated`, and removes the attributes that are not in
/// `attributes.stated` from the object.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `attributes.stated` has the read-only bit 0x01, which
///   uapi16_file_object_set_read_only() sets, 0x08 or 0x10, which mark a
///   volume label and a directory and are not attributes, or a bit above
///   0xff.
/// - EOPNOTSUPP: `attributes.stated` has a bit set that is none of the
///   attributes above, such as 0x40 or 0x80.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_set_dos_attributes(
    object: *mut uapi16_file_object,
    attributes: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_dos_attributes(attributes)) }
}

/// uapi16_file_object_dos_attributes() stores in `*ret_dos_attributes` the
/// DOS attributes that the object states, and those of them that are set,
/// as the bits of a FAT directory entry. For an object that states none of
/// them, the function stores 0 in both.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_file_object_dos_attributes(
    object: *const uapi16_file_object,
    ret_dos_attributes: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_dos_attributes` is NULL or
    // valid for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_dos_attributes, uapi16_file_object::dos_attributes) }
}

/// uapi16_file_object_set_symlink_target() sets the target of a symbolic link
/// to the `size` bytes at `target`, which need not be UTF-8 and are not
/// null-terminated. The manifest carries the target itself: the object gets one
/// contents object with the bytes as its literal, in place of the ones it had,
/// and fills in the values that it implies, such as the size. If `target` is
/// NULL, the function removes the target and all contents objects, regardless
/// of `size`. An empty target is set with a `target` that is not NULL and a
/// `size` of 0. To carry the data of a regular file in the manifest, use a
/// contents object with a literal, see uapi16_contents_object_set_literal().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The object is not a symbolic link.
/// - EINVAL: `size` is larger than PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_symlink_target(
    object: *mut uapi16_file_object,
    target: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `target` is NULL or valid for the
    // read of `size` bytes, unless `size` is 0.
    let target = unsafe { Bytes::optional(target, size) };
    let target = target.map(Bytes::get).transpose();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_symlink_target(target?)) }
}

/// uapi16_file_object_symlink_target() stores a pointer to the target of a
/// symbolic link in `*ret_target`, and its size in `*ret_size`: the literal
/// of the first contents object that holds the whole target, without an
/// encoding. The target is not null-terminated.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object is not a symbolic link, or the manifest does not
///   carry its target as one whole literal of the size of the object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_symlink_target(
    object: *const uapi16_file_object,
    ret_target: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and each of `ret_target` and
    // `ret_size` is NULL or valid for the write of what is stored there.
    unsafe { uapi16_file_object::read_bytes(object, ret_target, ret_size, uapi16_file_object::symlink_target) }
}

/// Summary: list the sources of the data of a file object
///
/// Page: These functions list the sources of the data of a
/// uapi16_file_object(3): where a consumer can get the data of the file,
/// and how to check it.
///
/// uapi16_file_object_next_source() returns the next source of the data of
/// `object`, in the order of the manifest. It stores in `*ret_source` the
/// first source at or after `*cursor` whose kind is in `accept`, sets its
/// `refused` field from the other bits of `accept`, and moves `*cursor`
/// past it. A caller starts with a cursor of 0. The cursor is not the index
/// of a source, which `uapi16_source_t.index` holds. Sources of other kinds
/// are skipped.
///
/// `size` is sizeof(*ret_source) as compiled by the caller, as for
/// clone3(2) and openat2(2), so the struct needs no initializer. The
/// function writes the fields that fit and no more, clears the rest, and
/// sets the bits of `mask` only for the fields that fit.
///
/// uapi16_file_object_next_source() does not check whether the object may
/// be used now. A caller checks that with
/// uapi16_file_object_check_validity().
///
/// Return value: 1 if it stored a source, or 0 if there are no more
/// sources, in which case it stores nothing. On failure, it returns a
/// negative errno value.
///
/// Errors:
///
/// - EINVAL: `cursor` is NULL, or `size` is smaller than the first version
///   of uapi16_source_t or larger than PTRDIFF_MAX.
/// - EOPNOTSUPP: `accept` contains a bit that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_next_source(
    object: *const uapi16_file_object,
    accept: uapi16_accept_flags_t,
    cursor: *mut usize,
    ret_source: *mut uapi16_source_t,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    // SAFETY: by the rules of the caller `cursor` is NULL or valid for the
    // read and the write of a size that nothing else reads or writes during
    // the call, and that is none of the `size` bytes of `ret_source`.
    let cursor = unsafe { cursor.as_mut() };
    // SAFETY: by the rules of the caller `ret_source` is NULL or valid for
    // the write of `size` bytes, which nothing else reads or writes during
    // the call: not even through `cursor`, which is none of them.
    let out = unsafe { SourceOut::new(ret_source, size) };
    let found = match (object, cursor, out) {
        (Some(object), Some(cursor), Ok(out)) => match Accept::from_bits(accept) {
            Some(accept) => object.next_source(accept, cursor, out),
            None => Err(uapi16_error::unknown()),
        },
        _ => Err(uapi16_error::misuse()),
    };
    match found {
        Ok(found) => c_int::from(found),
        Err(e) => ErrorOut::NONE.returned(Err(e)),
    }
}

/// uapi16_file_object_source_http_header() stores in `*ret_http_header` the
/// HTTP header field at `index`, counting from 0, of the source of `object`
/// whose `uapi16_source_t.index` is `source_index`. The strings belong to
/// the object, as those of a uapi16_source_t do, and the object overwrites
/// the value with zeros when it frees it.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `source_index` is not the index of a source of the object, or
///   `index` is not smaller than `uapi16_source_t.n_http_headers`.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_source_http_header(
    object: *const uapi16_file_object,
    source_index: usize,
    index: usize,
    ret_http_header: *mut uapi16_http_header_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_http_header` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_http_header, |object| {
            object.source_http_header(source_index, index)
        })
    }
}

/// uapi16_accept_from_encoding() stores in `*ret_accept` the bit of the
/// content coding `name`, ignoring the case of the name, as HTTP does. The
/// bit comes from the library that is loaded, which can know codings that
/// the program's uapi16.h does not name. A program can ask it for each
/// coding that it decodes.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `name` is NULL or not UTF-8.
/// - ENODATA: The content coding has no bit. Only
///   UAPI16_ACCEPT_ENCODING_OTHER accepts it.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_accept_from_encoding(
    name: *const c_char,
    ret_accept: *mut uapi16_accept_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // SAFETY: by the rules of the caller `ret_accept` is NULL or valid for
    // the write of a set of flags.
    let ret_accept = unsafe { Out::new(ret_accept) };
    let stored = match (name.read().map(CString::into_string), ret_accept.needed()) {
        (Some(Ok(name)), Ok(ret_accept)) => {
            let bit = Accept::from_encoding(&name).ok_or_else(uapi16_error::absent);
            bit.map(|bit| ret_accept.store(bit.bits()))
        }
        _ => Err(uapi16_error::misuse()),
    };
    ErrorOut::NONE.returned(stored)
}

/// uapi16_refused_name() returns the name of the refusal `refused`, such as
/// "unverifiable". The names never change. The string is a constant.
///
/// Return value: the name, "none" for UAPI16_REFUSED_NONE, or "unknown" for
/// a value that this version of the library does not define. It never
/// returns NULL.
#[no_mangle]
pub(super) extern "C" fn uapi16_refused_name(refused: RefusedNumber) -> *const c_char {
    uapi16_refused_t::name_of(refused).as_ptr()
}

/// Summary: get and set the contents objects of a file object
///
/// Page: These functions get and set the contents objects of a
/// uapi16_file_object(3), which describe where the data of the file is
/// stored, see uapi16_contents_object(3).
///
/// uapi16_file_object_set_contents() replaces the contents objects of
/// `object` with the `n_contents` contents objects at `contents`, in their
/// order, and takes ownership of them: the file object frees them, and the
/// function sets each pointer at `contents` to NULL. If `contents` is NULL
/// or `n_contents` is 0, the function removes all contents objects, and a
/// regular file has its data in the file of its own name next to the
/// manifest again. On failure, nothing changes, and the caller keeps every
/// contents object. The values that a reader filled in from the old
/// contents objects are dropped, and the object fills in the values that
/// the new ones imply, as uapi16_file_object_add_contents_object() does.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: A pointer at `contents` is NULL, or two of them point to the
///   same contents object.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_contents(
    object: *mut uapi16_file_object,
    contents: *mut *mut uapi16_contents_object,
    n_contents: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL, or valid for
    // the read and the write of `n_contents` pointers, each of which is NULL
    // or an object that nothing else uses during the call, and that the
    // caller uses no more once the call took it.
    let contents = unsafe { Handovers::new(contents, n_contents) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.set_contents(contents.ok_or_else(uapi16_error::misuse)?)
        })
    }
}

/// uapi16_file_object_add_contents_object() adds the contents object
/// `*contents` after the contents objects of `object`, as one more place to
/// get the data of the file from, and takes ownership of it: the file
/// object frees it, and the function sets `*contents` to NULL. On failure,
/// nothing changes, and the caller keeps the contents object. The object
/// fills in the values that its contents objects imply, as a reader does,
/// such as the size of the data if a contents object gives the size of all
/// of it.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `contents` or `*contents` is NULL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_add_contents_object(
    object: *mut uapi16_file_object,
    contents: *mut *mut uapi16_contents_object,
) -> c_int {
    // SAFETY: by the rules of the caller `contents` is NULL, or valid for
    // the read and the write of a pointer, which is NULL or an object that
    // nothing else uses during the call, and that the caller uses no more
    // once the call took it.
    let contents = unsafe { Handover::new(contents) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.add_contents_object(contents.ok_or_else(uapi16_error::misuse)?)
        })
    }
}

/// uapi16_file_object_contents() stores the number of contents objects of
/// the object in `*ret_count`. A regular file without any has its data in
/// the file of its own name next to the manifest.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_contents(
    object: *const uapi16_file_object,
    ret_count: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_count` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_count, uapi16_file_object::contents) }
}

/// uapi16_file_object_contents_object() stores the contents object at
/// `index` in `*ret_contents`, counting from 0 in their order. The contents
/// object belongs to the file object. The caller may read it with the
/// getters of uapi16_contents_object(3), but must not change or free it, or
/// pass it to uapi16_file_object_set_contents() or
/// uapi16_file_object_add_contents_object(). It stays valid until `object`
/// is freed, or until a function changes the contents objects of `object`:
/// uapi16_file_object_set_contents(),
/// uapi16_file_object_add_contents_object(),
/// uapi16_file_object_set_symlink_target(), uapi16_file_object_set_type(),
/// and uapi16_file_object_retain_features() if it removes the target of a
/// symbolic link. It also becomes invalid when a reader fills `object`
/// again.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `index` is not smaller than the number that
///   uapi16_file_object_contents() stores.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_contents_object(
    object: *const uapi16_file_object,
    index: usize,
    ret_contents: *mut *const uapi16_contents_object,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_contents` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_contents, |object| {
            object.contents_object(index).map(ptr::from_ref)
        })
    }
}

/// Summary: get and set the label, UUID and volume serial number of the
/// root's file system
///
/// Page: These functions get and set the label, the UUID and the volume
/// serial number of the file system of the root, the
/// uapi16_file_object(3) with the empty name.
///
/// uapi16_file_object_set_fs_label() sets the label of the file system to
/// `label`. If `label` is NULL, it removes the label. Only the root has a
/// label.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `label` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_fs_label(
    object: *mut uapi16_file_object,
    label: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `label` is NULL or a string that
    // does not change during the call.
    let label = unsafe { Text::new(label) };
    let label = label.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_fs_label(label?)) }
}

/// uapi16_file_object_fs_label() stores the label of the file system in
/// `*ret_fs_label`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no label.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_fs_label(
    object: *const uapi16_file_object,
    ret_fs_label: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fs_label` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_fs_label, uapi16_file_object::fs_label) }
}

/// uapi16_file_object_set_fs_uuid() sets the UUID of the file system to the
/// UUID at `uuid`. If `uuid` is NULL, it removes the UUID. Only the root has
/// one.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_fs_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.file_system_mut().map(|file_system| file_system.set_uuid(uuid))
        })
    }
}

/// uapi16_file_object_fs_uuid() stores the UUID of the file system in
/// `*ret_fs_uuid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no file system UUID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_fs_uuid(
    object: *const uapi16_file_object,
    ret_fs_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fs_uuid` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_fs_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object
                .file_system()?
                .uuid()
                .map(|uuid| *uuid.as_bytes())
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_fat_serial() sets the volume serial number of a
/// FAT or exFAT file system to the number at `serial`. If `serial` is NULL,
/// it removes the number. Only the root has one.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_fat_serial(
    object: *mut uapi16_file_object,
    serial: *const u32,
) -> c_int {
    // SAFETY: by the rules of the caller `serial` is NULL or valid for the
    // read of a serial number.
    let serial = unsafe { serial.as_ref() }.copied().map(FatSerial::new);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object
                .file_system_mut()
                .map(|file_system| file_system.set_fat_serial(serial))
        })
    }
}

/// uapi16_file_object_fat_serial() stores the volume serial number of a FAT
/// or exFAT file system in `*ret_fat_serial`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no volume serial number.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_fat_serial(
    object: *const uapi16_file_object,
    ret_fat_serial: *mut u32,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_fat_serial` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_fat_serial, |object| {
            object
                .file_system()?
                .fat_serial()
                .map(FatSerial::get)
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_fat_serial_from_uuid() stores in `*ret_fat_serial` the volume
/// serial number that the specification derives from the file system UUID
/// at `uuid`: its first four bytes, read as a big-endian number. A consumer
/// that creates a FAT or exFAT file system uses this number when the root
/// has a UUID but no volume serial number.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `uuid` is NULL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_fat_serial_from_uuid(
    uuid: *const uapi16_uuid_t,
    ret_fat_serial: *mut u32,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    // SAFETY: by the rules of the caller `ret_fat_serial` is NULL or valid
    // for the write of what is stored there.
    let ret_fat_serial = unsafe { Out::new(ret_fat_serial) };
    let derived = match (uuid, ret_fat_serial.needed()) {
        (Some(uuid), Ok(ret_fat_serial)) => {
            ret_fat_serial.store(FatSerial::from_uuid(&Uuid::new(*uuid)).get());
            Ok(())
        }
        _ => Err(uapi16_error::misuse()),
    };
    ErrorOut::NONE.returned(derived)
}

/// Summary: get and set the GPT partition fields of a file object
///
/// Page: These functions get and set the fields of a uapi16_file_object(3)
/// that describe a GPT partition: its label, UUID, type UUID and attribute
/// flags, and the disk UUID of the partition table.
///
/// uapi16_file_object_set_gpt_label() sets the label of the partition to
/// `label`. If `label` is NULL, it removes the label. The empty string is a
/// label, which a writer writes as "gptLabel":"", and differs from no
/// label: a consumer that creates a partition without a label should label
/// it with the name of the file object, as the specification says. Only a
/// regular file has a label. A writer refuses a label of more than
/// UAPI16_GPT_LABEL_MAX UTF-16 code units, or with a control character.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `label` is not UTF-8.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_label(
    object: *mut uapi16_file_object,
    label: *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `label` is NULL or a string that
    // does not change during the call.
    let label = unsafe { Text::new(label) };
    let label = label.optional().map(text_in).transpose();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_label(label?)) }
}

/// uapi16_file_object_gpt_label() stores the label of the partition in
/// `*ret_gpt_label`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no partition label.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_label(
    object: *const uapi16_file_object,
    ret_gpt_label: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_label` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_label, uapi16_file_object::gpt_label) }
}

/// uapi16_file_object_set_gpt_uuid() sets the UUID of the partition to the
/// UUID at `uuid`. If `uuid` is NULL, it removes the UUID. Only a regular
/// file has one.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_uuid(uuid))) }
}

/// uapi16_file_object_gpt_uuid() stores the UUID of the partition in
/// `*ret_gpt_uuid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no partition UUID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_uuid(
    object: *const uapi16_file_object,
    ret_gpt_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_uuid` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gpt_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object.gpt_field(GptPartition::uuid).map(|uuid| *uuid.as_bytes())
        })
    }
}

/// uapi16_file_object_set_gpt_type_uuid() sets the type UUID of the
/// partition to the UUID at `type_uuid`. If `type_uuid` is NULL, it removes
/// the type UUID. Only a regular file has one.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_type_uuid(
    object: *mut uapi16_file_object,
    type_uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `type_uuid` is NULL or valid for
    // the read of a UUID, which is its bytes.
    let type_uuid = unsafe { type_uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let type_uuid = type_uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_type_uuid(type_uuid))) }
}

/// uapi16_file_object_gpt_type_uuid() stores the type UUID of the partition
/// in `*ret_gpt_type_uuid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no partition type UUID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_type_uuid(
    object: *const uapi16_file_object,
    ret_gpt_type_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_type_uuid` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_gpt_type_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(), |object| {
            object.gpt_field(GptPartition::type_uuid).map(|uuid| *uuid.as_bytes())
        })
    }
}

/// uapi16_file_object_set_gpt_flags() sets the attribute flags of the
/// partition to the flags at `flags`: the whole 64-bit attribute field. If
/// `flags` is NULL, it removes the flags. Only a regular file has them. A
/// writer checks that they agree with the flags that
/// uapi16_file_object_set_gpt_named_flags() and
/// uapi16_file_object_set_read_only() set, each of which counts as cleared
/// if it is missing and the manifest records its feature. If the manifest
/// records UAPI16_FEATURE_GPT_FLAGS, a regular file without attribute flags
/// has UAPI16_GPT_FLAG_NO_AUTO and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM set
/// where uapi16_file_object_set_gpt_named_flags() sets them,
/// UAPI16_GPT_FLAG_READ_ONLY set where the file is read-only, and no other
/// flag. A reader fills that in, and the flags it filled in stay as they
/// are when those three are set later. uapi16_file_object_retain_features()
/// takes them from those three as they are before it removes any of them.
/// A writer leaves out attribute flags that are just those.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_flags(
    object: *mut uapi16_file_object,
    flags: *const uapi16_gpt_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `flags` is NULL or valid for the
    // read of the flags.
    let flags = unsafe { flags.as_ref() }.copied();
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.change_gpt(|gpt| gpt.set_flags(flags))) }
}

/// uapi16_file_object_gpt_flags() stores the attribute flags of the
/// partition in `*ret_gpt_flags`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no partition attribute flags.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_flags(
    object: *const uapi16_file_object,
    ret_gpt_flags: *mut uapi16_gpt_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_flags` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_flags, |object| object.gpt_field(GptPartition::flags)) }
}

/// uapi16_file_object_set_gpt_named_flags() sets the "no auto" and "grow
/// file system" flags of the partition, as their bits UAPI16_GPT_FLAG_NO_AUTO
/// and UAPI16_GPT_FLAG_GROW_FILE_SYSTEM. The bits in `flags.stated` are the
/// flags that the object states, and the bits in `flags.set` are those of
/// them that are set. The function removes the flags that are not in
/// `flags.stated`, and ignores the bits of `flags.set` that are not in
/// `flags.stated`, so `flags.set` can be the whole attribute field. Every
/// flag in `flags.stated` counts as stated, including one that a reader
/// filled in and that the caller passes back. So the caller sets in
/// `flags.stated` only the flags that it means to state. Only a regular
/// file has these flags.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `flags.stated` has UAPI16_GPT_FLAG_READ_ONLY, which
///   uapi16_file_object_set_read_only() sets.
/// - EOPNOTSUPP: `flags.stated` has a bit set that is none of the flags
///   above.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_named_flags(
    object: *mut uapi16_file_object,
    flags: uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_named_flags(flags)) }
}

/// uapi16_file_object_gpt_named_flags() stores in `*ret_gpt_named_flags`
/// which of the "no auto" and "grow file system" flags the object states,
/// and those of them that are set, as their bits. For an object that states
/// neither, the function stores 0 in both.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_named_flags(
    object: *const uapi16_file_object,
    ret_gpt_named_flags: *mut uapi16_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_named_flags` is NULL or
    // valid for the write of what is stored there.
    unsafe { uapi16_file_object::read(object, ret_gpt_named_flags, uapi16_file_object::gpt_named_flags) }
}

/// uapi16_file_object_set_gpt_disk_uuid() sets the disk UUID to the UUID at
/// `uuid`. This is the disk UUID of the GPT partition table whose
/// partitions the file objects describe. If `uuid` is NULL, the function
/// removes the disk UUID. Only the root has one.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_gpt_disk_uuid(
    object: *mut uapi16_file_object,
    uuid: *const uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `uuid` is NULL or valid for the
    // read of a UUID, which is its bytes.
    let uuid = unsafe { uuid.cast::<[u8; UAPI16_UUID_SIZE]>().as_ref() };
    let uuid = uuid.map(|uuid| Uuid::new(*uuid));
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_gpt_disk_uuid(uuid)) }
}

/// uapi16_file_object_gpt_disk_uuid() stores the disk UUID of the GPT
/// partition table in `*ret_gpt_disk_uuid`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no disk UUID.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_gpt_disk_uuid(
    object: *const uapi16_file_object,
    ret_gpt_disk_uuid: *mut uapi16_uuid_t,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_gpt_disk_uuid` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(
            object,
            ret_gpt_disk_uuid.cast::<[u8; UAPI16_UUID_SIZE]>(),
            uapi16_file_object::gpt_disk_uuid,
        )
    }
}

/// Summary: get and set the features, the order and the completeness of a
/// manifest
///
/// Page: These functions get and set the features that a manifest records,
/// the order of its file objects and which files of its tree it lists. The
/// root of the manifest, the uapi16_file_object(3) with the empty name,
/// holds them.
///
/// uapi16_file_object_set_features() sets the features that the manifest
/// records to the `n_features` features at `features`, and no others. If
/// `features` is NULL or `n_features` is 0, the manifest records no
/// features. On failure, the object is unchanged. Only the root has
/// features. The setters accept them on any object, but a writer refuses
/// any object other than the root that has them. A root that lists no
/// features records the default ones. So setting the default features on
/// the root removes its list, and setting no features removes the list
/// from any other object. uapi16_writer_begin() writes the features
/// unchanged, and a manifest writer accepts a root with the features of its
/// options or with the default ones, see uapi16_manifest_writer_add_object().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The list contains UAPI16_FEATURE_NONE or a number above
///   INT_MAX.
/// - EOPNOTSUPP: The list contains a feature that this version of the
///   library does not define, and no value that fails with EINVAL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_features(
    object: *mut uapi16_file_object,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features unless that count is 0 or
    // more than anything in memory holds, and they do not change during the
    // call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_features(features.features()?)) }
}

/// uapi16_file_object_add_feature() adds the feature `feature` to the
/// features that the manifest records. For a root that lists none, it adds
/// the feature to the default features, and for any other object to an
/// empty list.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
/// - EOPNOTSUPP: `feature` is a feature that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_add_feature(
    object: *mut uapi16_file_object,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.add_feature(feature)) }
}

/// uapi16_file_object_remove_feature() removes the feature `feature` from
/// the features that the manifest records. For a root that lists none, it
/// removes the feature from the default features. A feature that this
/// version of the library does not define cannot be recorded, so removing
/// it has no effect.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_remove_feature(
    object: *mut uapi16_file_object,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.remove_feature(feature)) }
}

/// uapi16_file_object_has_feature() returns whether the manifest records
/// the feature `feature`: whether the root lists it, or, for a root that
/// lists none, whether it is one of the default features, see
/// uapi16_feature_is_default(). Any other object records a feature only if
/// uapi16_file_object_set_features() or uapi16_file_object_add_feature()
/// gave it one, so a file object that uapi16_reader_next() reads has none.
/// To find out what a manifest records, call the function on the root of
/// the reader, see uapi16_reader_root().
///
/// Return value: true if the manifest records the feature, and false
/// otherwise, including when `object` is NULL, or `feature` is
/// UAPI16_FEATURE_NONE or a feature that this version of the library does
/// not define.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_file_object_has_feature(
    object: *const uapi16_file_object,
    feature: FeatureNumber,
) -> bool {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((object, feature), (Some(object), Some(feature)) if object.recorded_features().contains(feature))
}

/// uapi16_file_object_set_order() sets the order of the file objects of the
/// manifest to `order`. UAPI16_ORDER_CODEPOINT is the only order.
/// UAPI16_ORDER_NONE removes it, for a manifest whose writer lists the file
/// objects in its own order. Only the root has an order. The setter accepts
/// it on any object, but a writer refuses any object other than the root
/// that has one. A new root declares the code point order, see
/// uapi16_file_object_new().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EOPNOTSUPP: `order` is an order that this version of the library does
///   not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_order(
    object: *mut uapi16_file_object,
    order: OrderNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_order(order)) }
}

/// uapi16_file_object_order() stores the order of the file objects of the
/// manifest in `*ret_order`.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object declares no order.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_order(
    object: *const uapi16_file_object,
    ret_order: *mut OrderNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_order` is NULL or valid for
    // the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_order, |object| {
            object.order().map(|order| order as OrderNumber)
        })
    }
}

/// uapi16_file_object_set_complete() sets the completeness of the manifest
/// to `complete`, see uapi16_complete_t. UAPI16_COMPLETE_YES removes the
/// field. Only the root has the field. The setter accepts it on any object,
/// but a writer refuses any object other than the root that has it.
/// uapi16_writer_begin() writes it unchanged. A manifest writer lists every
/// file of the tree and declares that it does, whatever the root declares,
/// see uapi16_manifest_writer_add_object().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EOPNOTSUPP: `complete` is a value that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_complete(
    object: *mut uapi16_file_object,
    complete: CompleteNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_complete(complete)) }
}

/// uapi16_file_object_complete() stores the completeness of the manifest in
/// `*ret_complete`. For an object without the field, the function stores
/// UAPI16_COMPLETE_YES. A reader checks the file objects against what the
/// root declares, see uapi16_reader_next(). A consumer that builds a file
/// system from a manifest should refuse one that is not complete, as the
/// specification recommends, rather than make up the directories that the
/// manifest leaves out.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_complete(
    object: *const uapi16_file_object,
    ret_complete: *mut CompleteNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_complete` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_complete, |object| {
            object.complete().map(|complete| complete as CompleteNumber)
        })
    }
}

/// uapi16_file_object_has_stated_feature() returns whether the object has a
/// field of the feature `feature`. A manifest that holds the object must
/// record each such feature. Values that a reader filled in do not count.
///
/// Return value: true if the object has a field of the feature, and false
/// otherwise, including when `object` is NULL, or `feature` is
/// UAPI16_FEATURE_NONE or a feature that this version of the library does
/// not define.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_file_object_has_stated_feature(
    object: *const uapi16_file_object,
    feature: FeatureNumber,
) -> bool {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((object, feature), (Some(object), Some(feature)) if object.stated_features().contains(feature))
}

/// uapi16_file_object_retain_features() removes the fields of every feature
/// that is not among the `n_features` features at `features`. A caller can
/// set everything that it knows about a file, and then keep only what its
/// manifest records. If `features` is NULL or `n_features` is 0, the
/// function keeps no fields of any feature. The list can contain a feature
/// that this version of the library does not define, since the object has
/// no fields of it. The name, the type and the fields that belong to no
/// feature stay. Without UAPI16_FEATURE_SYMLINK, the target of a symbolic
/// link is removed. The contents objects of a regular file belong to no
/// feature, and stay. Attribute flags of a partition that a reader filled
/// in take the flags that the read-only state and the "no auto" and "grow
/// file system" flags give before the function removes any of them, and
/// count as stated from then on where one that it removes is set, so that
/// the partition keeps that flag. On failure, the object is unchanged.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The list contains UAPI16_FEATURE_NONE or a number above
///   INT_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_retain_features(
    object: *mut uapi16_file_object,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features unless that count is 0 or
    // more than anything in memory holds, and they do not change during the
    // call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.retain_features(features.known_features()?)) }
}

/// uapi16_file_object_set_valid_since_usec() sets the start of the window
/// of validity to `usec` microseconds since the Epoch: the time from which
/// the file may be used. 0 removes it. Any object can have a start, an end
/// and a validity, the root as well, whose window of validity applies to
/// the whole manifest. What an object inherits from the directories that it
/// is in and from the root counts only in
/// uapi16_file_object_check_validity().
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_valid_since_usec(
    object: *mut uapi16_file_object,
    usec: u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.change_validity_window(|window| window.set_valid_since_usec(usec))
        })
    }
}

/// uapi16_file_object_valid_since_usec() stores the start of the window of
/// validity in `*ret_valid_since_usec`, from the object's own field. For an
/// object without the field, the function stores 0. To find out whether
/// the object may be used, call uapi16_file_object_check_validity(): the
/// windows of the directories that the object is in and of the root, and
/// their revocations, are in none of the object's own fields.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_valid_since_usec(
    object: *const uapi16_file_object,
    ret_valid_since_usec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_valid_since_usec` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_valid_since_usec, |object| {
            Ok(object.validity_window()?.valid_since_usec())
        })
    }
}

/// uapi16_file_object_set_valid_until_usec() sets the end of the window of
/// validity to `usec` microseconds since the Epoch: the time from which the
/// file must no longer be used. UAPI16_TIME_NONE removes it. Unlike for the
/// start, 0 is a valid end.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_valid_until_usec(
    object: *mut uapi16_file_object,
    usec: u64,
) -> c_int {
    let usec = (usec != UAPI16_TIME_NONE).then_some(usec);
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_file_object::change(object, |object| {
            object.change_validity_window(|window| window.set_valid_until_usec(usec))
        })
    }
}

/// uapi16_file_object_valid_until_usec() stores the end of the window of
/// validity in `*ret_valid_until_usec`, from the object's own field.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: The object has no end of validity.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_valid_until_usec(
    object: *const uapi16_file_object,
    ret_valid_until_usec: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_valid_until_usec` is NULL or
    // valid for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_valid_until_usec, |object| {
            object
                .validity_window()?
                .valid_until_usec()
                .ok_or_else(uapi16_error::absent)
        })
    }
}

/// uapi16_file_object_set_validity() sets the validity of the file to
/// UAPI16_VALIDITY_REVOKED, or removes it with UAPI16_VALIDITY_GOOD.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EOPNOTSUPP: `validity` is a state that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_set_validity(
    object: *mut uapi16_file_object,
    validity: ValidityNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_file_object::change(object, |object| object.set_validity(validity)) }
}

/// uapi16_file_object_validity() stores the validity of the file in
/// `*ret_validity`, from the object's own field. For an object without the
/// field, the function stores UAPI16_VALIDITY_GOOD.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_validity(
    object: *const uapi16_file_object,
    ret_validity: *mut ValidityNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call, and `ret_validity` is NULL or valid
    // for the write of what is stored there.
    unsafe {
        uapi16_file_object::read(object, ret_validity, |object| {
            Ok(uapi16_validity_t::from(object.validity_window()?.validity()) as ValidityNumber)
        })
    }
}

/// Summary: get, set and check the validity of a file object
///
/// Page: These functions get, set and check the validity of a
/// uapi16_file_object(3): the window of time in which the file may be used,
/// and whether it is revoked.
///
/// uapi16_file_object_check_validity() checks that the object may be used
/// at the time `now_usec`, in microseconds since the Epoch: the object is
/// not revoked, the time is inside its window of validity, and it is inside
/// the windows of the directories that the object is in and of the root,
/// none of which is revoked. The specification says: "If a directory file
/// object is invalidated via these two settings, then all file objects
/// within it are invalidated implicitly too." and "If a directory file
/// object is revoked, then all file objects within it are revoked
/// implicitly too." A revocation takes precedence over the windows. A
/// reader records the inherited windows and revocations in each object that
/// it returns. An object created with uapi16_file_object_new() inherits
/// none, and neither does one that uapi16_file_object_set_name() moves to
/// another directory.
///
/// In a manifest that is not complete and declares no order, a file object
/// below a directory that the manifest lists, but not among the file
/// objects that follow it right away, does not inherit the window or the
/// revocation of that directory, see uapi16_reader_next(). A caller that
/// relies on the windows or the revocations of directories must refuse
/// such a manifest if its root declares no order.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EKEYREVOKED (UAPI16_ERROR_REVOKED): The object, a directory that it is
///   in, or the root is revoked. The message names that directory, or the
///   manifest if it is the root.
/// - EKEYEXPIRED (UAPI16_ERROR_NOT_YET_VALID): `now_usec` is before the
///   start of the window of the object, of a directory that it is in, or of
///   the root. The message names that directory, or the manifest if it is
///   the root's window.
/// - EKEYEXPIRED (UAPI16_ERROR_EXPIRED): `now_usec` is at or after the end
///   of the window of the object, of a directory that it is in, or of the
///   root. The message names that directory, or the manifest if it is the
///   root's window.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_file_object_check_validity(
    object: *const uapi16_file_object,
    now_usec: u64,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `object` is NULL or an object that
    // nothing changes during the call.
    let object = unsafe { object.as_ref() };
    let checked = match object {
        Some(object) if reterr_error.is_clear() => object.check_validity(now_usec),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(checked)
}
